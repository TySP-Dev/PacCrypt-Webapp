//! Builds the port and uses it as a visitor would, in Quilt Lite.

#![allow(clippy::unwrap_used)]

use std::{
    collections::HashMap,
    fs,
    io::Cursor,
    net::SocketAddr,
    path::Path,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use accesskit::Node;
use paccrypt_core::{
    Algorithm,
    account::{Binding, backup, envelope, keyring::Keyring, profile::Profile},
    engine, pacshare,
    stream::StreamDecryptor,
    totp::Account,
    util::unb64,
};
use quilt_engine::{Ask, Choosing, KeyPress, Limits, News, NoStorage, OpenFile, Values, Viewport, Wish};
use quilt_lite::{Lite, Page, Settings};
use quilt_names::{Address, SiteKey, SitePath};
use quilt_net::{Content, MediaType, Network, Refusal, Server, Site, SiteSecret};
use tokio::runtime::Runtime;

/// Longer than anything here should take, even on a busy computer.
const PATIENCE: Duration = Duration::from_secs(30);
const VIEWPORT: Viewport = Viewport {
    width: 900,
    height: 1000,
    scale: 1.0,
    reduced_motion: true,
    dark: true,
};

/// The site's files, with the code just built.
static FILES: LazyLock<HashMap<String, Vec<u8>>> = LazyLock::new(|| {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    // A folder of its own, because the one in use is locked while tests run.
    let code = quilt_build::build(here, Some(&here.join("target/page"))).unwrap();
    let mut files = HashMap::from([("/paccrypt.wasm".to_owned(), code)]);
    for entry in fs::read_dir(here.join("site")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let name = format!("/{name}");
        files.entry(name).or_insert_with(|| fs::read(&path).unwrap());
    }
    files
});

struct Files;

impl Site for Files {
    async fn get(&self, path: SitePath) -> Result<Content, Refusal> {
        let body = FILES.get(path.as_str()).ok_or(Refusal::NotFound)?.clone();
        Ok(Content {
            media_type: MediaType::for_file_name(path.as_str()),
            len: body.len() as u64,
            body: Box::new(Cursor::new(body)),
        })
    }
}

struct Bench {
    _runtime: Runtime,
    _lite: Lite,
    page: Page,
    /// Where the visitor is choosing files.
    choosing: Option<Choosing>,
    /// What the site keeps, once the visitor said yes to that. Pages can share it.
    disk: Option<Disk>,
    /// The last thing that went on the clipboard.
    clipboard: String,
    /// A file that the page wants to save.
    download: Option<Ask>,
}

type Disk = Arc<Mutex<Values>>;

impl Bench {
    /// A page whose visitor says yes to storage, copying and the time.
    fn with_disk(disk: &Disk) -> Self {
        let mut bench = Self::new();
        bench.disk = Some(disk.clone());
        bench
    }

    /// Answers what the page asks for, as the browser does.
    fn answer(&mut self) {
        let Some(disk) = self.disk.clone() else {
            return;
        };
        for ask in self.page.take_asks() {
            if matches!(ask.wish, Wish::Download(_)) {
                self.download = Some(ask);
                continue;
            }
            let Some(ask) = self.page.allow(ask) else { continue };
            match &ask.wish {
                Wish::Stored => {
                    let values = disk.lock().unwrap().clone();
                    self.page.stored(&ask, Ok(values));
                }
                Wish::Save(name, value) => {
                    let mut disk = disk.lock().unwrap();
                    let used: usize = disk
                        .iter()
                        .filter(|(kept, _)| *kept != name)
                        .map(|(_, value)| value.len())
                        .sum();
                    let result = match value {
                        Some(value) if used + value.len() > 1024 * 1024 => Err(NoStorage::TooMuch),
                        Some(value) => {
                            disk.insert(name.clone(), value.clone());
                            Ok(Values::new())
                        }
                        None => {
                            disk.remove(name);
                            Ok(Values::new())
                        }
                    };
                    self.page.stored(&ask, result);
                }
                Wish::Copy(text) => {
                    self.clipboard = text.clone();
                    self.page.answer(&ask, Ok(String::new()));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn new() -> Self {
        Self::at(None)
    }

    /// A page opened with something after the `#` of its address.
    fn at(place: Option<String>) -> Self {
        LazyLock::force(&FILES);
        let runtime = Runtime::new().unwrap();
        let secret = SiteSecret::generate().unwrap();
        let network = Network::Local { port: 0 };
        let server = runtime.block_on(Server::bind(network, &secret)).unwrap();
        let (site, at): (SiteKey, SocketAddr) = (secret.site_key(), server.listening_on()[0]);
        runtime.spawn(async move { server.run(Files).await });
        let settings = Settings {
            network,
            places: HashMap::from([(site, at)]),
            uses_installed_fonts: false,
            has_prompts: true,
            // As in the browser. The passphrase alone takes 64 MiB.
            limits: Limits::default(),
            ..Settings::default()
        };
        let lite = Lite::new(settings).unwrap();
        let path = SitePath::from_decoded("/index.quilt").unwrap();
        let mut address = Address::new(site, path);
        address.place = place.clone();
        let page = lite.open(address, VIEWPORT, Arc::new(|| {})).unwrap();
        let mut bench = Self {
            _runtime: runtime,
            _lite: lite,
            page,
            choosing: None,
            disk: None,
            download: None,
            clipboard: String::new(),
        };
        if place.is_none() {
            bench.wait(|bench| {
                let words = bench.words();
                words.contains(" bits") && !words.contains("~ 0 bits")
            });
        }
        bench
    }

    #[track_caller]
    fn wait(&mut self, until: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        loop {
            self.page.update().unwrap();
            self.hear_news();
            self.answer();
            if until(self) {
                break;
            }
            self.page.begin_frame().unwrap();
            let is_fine = !self.words().contains("This page can't be shown");
            assert!(is_fine && start.elapsed() < PATIENCE, "{}", self.words());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn hear_news(&mut self) {
        // Styles and code that aren't right don't go unnoticed.
        for news in self.page.take_news() {
            match news {
                News::Problem(problem) => panic!("{problem}"),
                News::Choose(choosing) => self.choosing = Some(choosing),
                _ => {}
            }
        }
    }

    /// Everything on the page, as assistive tools read it.
    fn words(&self) -> String {
        let tree = self.page.view().describe();
        let nodes = tree.nodes.iter();
        let words = nodes.filter_map(|(_, node)| node.value().or_else(|| node.label()));
        words.collect::<Vec<_>>().join("|")
    }

    fn key(&mut self, key: &str) {
        let press = KeyPress {
            down: true,
            repeat: false,
            key,
            code: key,
            text: None,
            shift: false,
            control: false,
            alt: false,
        };
        self.page.key(&press).unwrap();
    }

    /// Goes to a control with the keyboard, by its name.
    #[track_caller]
    fn go_to(&mut self, name: &str) {
        self.go_to_a("", name);
    }

    /// The same for one kind of control.
    #[track_caller]
    fn go_to_a(&mut self, role: &str, name: &str) {
        let is_it = |node: &Node| {
            let is_role = role.is_empty() || format!("{:?}", node.role()) == role;
            is_role && node.label() == Some(name)
        };
        // The page's code may still be about to show it.
        self.wait(|bench| {
            let tree = bench.page.view().describe();
            tree.nodes.iter().any(|(_, node)| is_it(node))
        });
        for _ in 0..200 {
            self.key("Tab");
            let tree = self.page.view().describe();
            let mut nodes = tree.nodes.iter();
            let (_, node) = nodes.find(|(id, _)| *id == tree.focus).unwrap();
            if is_it(node) {
                return;
            }
        }
        panic!("the keyboard doesn't reach {name}: {}", self.words());
    }

    fn picture(&mut self, name: &str) {
        if let Some(folder) = std::env::var_os("QUILT_PICTURES") {
            let mut pixels = vec![0; (VIEWPORT.width * VIEWPORT.height * 4) as usize];
            self.page.draw(&mut pixels).unwrap();
            fs::write(Path::new(&folder).join(format!("{name}.raw")), pixels).unwrap();
        }
    }
}

#[test]
fn makes_passwords() {
    let mut bench = Bench::new();
    bench.picture("port-tools");
    assert!(bench.words().contains("~ 130 bits"), "{}", bench.words());
    let before = bench.words();
    bench.go_to("New");
    bench.key("Enter");
    bench.wait(|bench| bench.words() != before);

    for set in ["A-Z", "0-9", "!@#"] {
        bench.go_to(set);
        bench.key(" ");
    }
    bench.wait(|bench| bench.words().contains("~ 94 bits"));
    bench.go_to("a-z");
    bench.key(" ");
    bench.wait(|bench| bench.words().contains("Choose at least one character set."));
    bench.key(" ");
    bench.wait(|bench| bench.words().contains("~ 94 bits"));
}

/// What the web app encrypted once, and must always open.
fn known() -> serde_json::Value {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"));
    let file = file.join("../crates/paccrypt-core/tests/vectors/known.json");
    serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
}

impl Bench {
    /// Goes to a control and types.
    #[track_caller]
    fn fill(&mut self, name: &str, text: &str) {
        self.go_to(name);
        self.page.insert_text(text).unwrap();
    }

    fn select_all(&mut self) {
        let press = KeyPress {
            down: true,
            repeat: false,
            key: "a",
            code: "KeyA",
            text: None,
            shift: false,
            control: true,
            alt: false,
        };
        self.page.key(&press).unwrap();
    }

    #[track_caller]
    fn press(&mut self, name: &str) {
        self.go_to_a("Button", name);
        self.key("Enter");
    }

    #[track_caller]
    fn wait_for(&mut self, words: &str) {
        self.wait(|bench| bench.words().contains(words));
    }

    /// Says yes to the next thing that the page asks the visitor.
    fn allow(&mut self) {
        assert!(self.allow_for_app().is_none());
    }

    /// The same for something that the browser has to do itself.
    fn allow_for_app(&mut self) -> Option<Ask> {
        let ask = self.next_ask();
        self.page.allow(ask)
    }

    fn next_ask(&mut self) -> Ask {
        let start = Instant::now();
        loop {
            self.page.update().unwrap();
            if let Some(ask) = self.page.take_asks().pop() {
                return ask;
            }
            assert!(start.elapsed() < PATIENCE, "nothing was asked: {}", self.words());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Chooses another radio button, from the one that is chosen now.
    fn choose(&mut self, from: &str, key: &str) {
        self.go_to_a("RadioButton", from);
        self.key(key);
    }

    /// The only text on the page that can be something encrypted.
    fn encrypted(&self) -> String {
        let words = self.words();
        let is_long = |word: &&str| word.len() > 50 && !word.contains(' ');
        words.split('|').find(is_long).unwrap().to_owned()
    }
}

#[test]
fn opens_what_the_web_app_encrypted() {
    let known = known();
    let mut bench = Bench::new();
    bench.choose("Encrypt", "ArrowRight");
    bench.wait_for("Decrypt text");
    bench.choose("AES-GCM", "ArrowLeft");
    for item in known["text"].as_array().unwrap() {
        let field = |name: &str| item[name].as_str().unwrap();
        bench.go_to("The encrypted text");
        bench.select_all();
        bench.page.insert_text(field("ciphertext")).unwrap();
        bench.fill("Password", field("password"));
        bench.key("Enter");
        let label = Algorithm::parse(field("alg")).unwrap().label();
        bench.wait_for(&format!("Decrypted ({label})."));
        // Quilt shows either kind of line end as a new line.
        let plain = &field("plaintext").replace("\r\n", "\n");
        assert!(bench.words().contains(plain), "{plain}: {}", bench.words());
        // The next one has to change the message again.
        bench.fill("Password", "wrong");
        bench.key("Enter");
        bench.wait_for("Wrong password or key, or the data was changed.");
        assert!(plain.is_empty() || !bench.words().contains(&format!("|{plain}|")));
    }
}

#[test]
fn encrypts_text_that_the_web_app_opens() {
    let mut bench = Bench::new();
    let message = "Meet at *noon*\n<b>not</b> later";
    bench.fill("Your message", message);
    for label in ["AES-GCM", "XChaCha20-Poly1305", "AES-CBC"] {
        bench.fill("Password", "pass word");
        bench.press("Encrypt");
        bench.wait_for("Encrypted. Share the text, and send");
        let (found, text) = engine::decrypt_text_auto(&bench.encrypted(), "pass word", &[200_000]).unwrap();
        assert_eq!((found.label(), text.as_str()), (label, message));
        bench.picture("port-text");
        // An empty password is refused, and hides the last result.
        bench.go_to("Password");
        bench.key("Enter");
        bench.wait_for("Enter a password.");
        bench.choose(label.trim_end_matches("-Poly1305"), "ArrowRight");
    }
}

#[test]
fn uses_rsa_keys() {
    let known = known();
    let rsa = &known["rsa"];
    let field = |name: &str| rsa[name].as_str().unwrap();
    let mut bench = Bench::new();
    bench.choose("AES-GCM", "ArrowLeft");
    bench.wait_for("Paste a key in PEM format");
    bench.fill("Your message", "for one reader");
    bench.fill("PEM key", field("public_pem"));
    bench.press("Import");
    bench.wait_for("Public key, 4096 bits");
    bench.press("Encrypt");
    bench.wait_for("Encrypted.");
    let sent = bench.encrypted();

    bench.choose("Encrypt", "ArrowRight");
    bench.wait_for("Decrypt text");
    bench.press("Decrypt");
    bench.wait_for("This needs the private key.");
    bench.fill("PEM key", field("private_pem"));
    bench.press("Import");
    bench.wait_for("Key pair, 4096 bits");
    bench.go_to("The encrypted text");
    bench.select_all();
    bench.page.insert_text(&sent).unwrap();
    bench.press("Decrypt");
    bench.wait_for("Decrypted (AES-GCM).");
    assert!(bench.words().contains("|for one reader|"));
}

#[test]
fn makes_rsa_keys() {
    let mut bench = Bench::new();
    bench.choose("AES-GCM", "ArrowLeft");
    bench.wait_for("Paste a key in PEM format");
    bench.press("Make a key pair");
    bench.wait_for("Making a key.");
    let ask = bench.next_ask();
    assert_eq!(ask.wish, Wish::Work);
    bench.page.refuse(&ask);
    bench.wait_for("No key was made");

    bench.fill("Your message", "for my own eyes");
    bench.press("Make a key pair");
    bench.wait_for("Making a key.");
    bench.allow();
    let start = Instant::now();
    while !bench.words().contains("Key pair, 4096 bits") {
        bench.page.update().unwrap();
        assert!(start.elapsed() < Duration::from_secs(150), "{}", bench.words());
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("made in {:?}", start.elapsed());
    assert!(bench.words().contains("BEGIN PUBLIC KEY"));
    bench.press("Encrypt");
    bench.wait_for("Encrypted.");
    // The box above holds the private key, which has long lines too.
    let words = bench.words();
    let words = words.split_once("Encrypted.").unwrap().1;
    let sent = words.split('|').find(|word| word.len() > 500).unwrap();
    bench.choose("Encrypt", "ArrowRight");
    bench.wait_for("Decrypt text");
    bench.go_to("The encrypted text");
    bench.select_all();
    bench.page.insert_text(sent).unwrap();
    bench.press("Decrypt");
    bench.wait_for("Decrypted (AES-GCM).");
    assert!(bench.words().contains("|for my own eyes|"));
}

#[test]
fn shows_codes() {
    let mut bench = Bench::new();
    bench.fill("Authenticator secret or otpauth:// link", "not one");
    bench.key("Enter");
    bench.wait_for("The secret isn't valid base32");
    let link = "otpauth://totp/Mail:fox?secret=JBSWY3DPEHPK3PXP&issuer=Mail";
    bench.fill("Authenticator secret or otpauth:// link", link);
    bench.key("Enter");
    bench.wait_for("needs the time");
    bench.allow();
    bench.wait_for("new code in");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let account = Account::parse(link, "", "").unwrap();
    let codes = [now - 1, now].map(|now| account.code(now).unwrap());
    let is_there = |code: &String| bench.words().contains(&format!("{} {}", &code[..3], &code[3..]));
    assert!(codes.iter().any(is_there), "{}", bench.words());
    assert!(bench.words().contains("Mail, fox"));
    bench.picture("port-code");
    bench.press("Clear");
    bench.wait(|bench| !bench.words().contains("Mail, fox"));
}

impl Bench {
    /// Chooses files with a control.
    fn choose_files(&mut self, control: &str, files: &[&Path]) {
        self.go_to(control);
        self.key("Enter");
        self.wait(|bench| bench.choosing.is_some());
        let files = files.iter().map(|path| OpenFile::open(path).unwrap());
        let choosing = self.choosing.take().unwrap();
        self.page.chose(&choosing, files.collect()).unwrap();
    }

    /// Lets the page save a file, and returns its name and what is in it.
    fn save(&mut self, button: &str) -> (String, Vec<u8>) {
        self.press(button);
        let ask = self.allow_for_app().unwrap();
        let Wish::Download(file) = &ask.wish else {
            panic!("{ask:?}");
        };
        let file = (file.name.clone(), file.data.clone());
        self.page.downloaded(&ask, Ok(()));
        file
    }
}

#[test]
fn encrypts_and_opens_files() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("a: photo?.png");
    let data: Vec<u8> = (0..3_000_000_u32).map(|at| (at / 7) as u8).collect();
    fs::write(&path, &data).unwrap();
    let mut bench = Bench::new();
    bench.press("Encrypt files");
    bench.wait_for("Choose one or more files first.");
    bench.choose_files("Choose files", &[&path]);
    bench.fill("File password", "open me");
    bench.key("Enter");
    bench.wait_for("Done. Save what you want to keep.");
    bench.picture("port-files");
    let (name, closed) = bench.save("Save");
    bench.wait_for("|saved|");
    assert_eq!(name, "a_ photo_.png.paccrypt");
    // The web app reads it with the same code.
    let (mut stream, info) = StreamDecryptor::new("open me", &closed).unwrap();
    let first = &closed[info.header_len..][..stream.ciphertext_chunk_len()];
    assert_eq!(*stream.push(first, false).unwrap(), data[..1024 * 1024]);

    // What the web app made, and what this did.
    let known = known();
    let old = &known["file"][2];
    let from_web = folder.path().join("old.txt.aes_cbc.encrypted");
    fs::write(&from_web, unb64(old["ciphertext_b64"].as_str().unwrap()).unwrap()).unwrap();
    let from_here = folder.path().join(&name);
    fs::write(&from_here, &closed).unwrap();
    bench.choose("Encrypt files", "ArrowRight");
    bench.wait(|bench| bench.words().matches("Decrypt files").count() == 3);
    bench.choose_files("Choose files", &[&from_web]);
    bench.fill("File password", old["password"].as_str().unwrap());
    bench.key("Enter");
    bench.wait_for("|old.txt|");
    let (name, opened) = bench.save("Save");
    assert_eq!(name, "old.txt");
    assert_eq!(opened, unb64(old["plaintext_b64"].as_str().unwrap()).unwrap());

    bench.choose_files("Choose files", &[&from_here]);
    bench.fill("File password", "wrong");
    bench.key("Enter");
    bench.wait_for("Wrong password or key, or the data was changed.");
    bench.fill("File password", "open me");
    bench.key("Enter");
    bench.wait_for("|a_ photo_.png|");
    assert_eq!(bench.save("Save").1, data);
}

const PASSPHRASE: &str = "seven Quiet otters paint!";

impl Bench {
    /// Saves the file that the page offers.
    fn take_download(&mut self) -> (String, Vec<u8>) {
        self.wait(|bench| bench.download.is_some());
        let ask = self.download.take().unwrap();
        let ask = self.page.allow(ask).unwrap();
        let Wish::Download(file) = &ask.wish else {
            panic!("{ask:?}");
        };
        let file = (file.name.clone(), file.data.clone());
        self.page.downloaded(&ask, Ok(()));
        file
    }

    fn open_vault_tab(&mut self) {
        self.go_to_a("Tab", "Tools");
        self.key("ArrowRight");
        self.press("Open the vault");
    }

    /// Makes a vault, and returns its recovery code.
    fn make_vault(&mut self) -> String {
        self.open_vault_tab();
        self.wait_for("Make a vault");
        let code = self.make_vault_from_form();
        self.wait_for("No logins yet.");
        self.wait_for("Saved, encrypted, on this device.");
        code
    }

    fn make_vault_from_form(&mut self) -> String {
        self.fill("New passphrase", PASSPHRASE);
        self.fill("Repeat the passphrase", PASSPHRASE);
        self.key("Enter");
        self.wait_for("Your recovery code");
        let words = self.words();
        let is_code =
            |word: &&str| word.split('-').count() > 4 && word.split('-').all(|part| part.len() == 4);
        let code = words.split('|').find(is_code).unwrap().to_owned();
        self.press("I saved it");
        self.wait_for("Type the last group exactly");
        self.fill("Last group of the recovery code", &code[code.len() - 4..]);
        self.key("Enter");
        code
    }

    fn unlock(&mut self, passphrase: &str) {
        self.fill("Passphrase", passphrase);
        self.key("Enter");
    }

    fn add_login(&mut self, name: &str, user: &str, password: &str) {
        self.press("Add a login");
        self.fill("Login name", name);
        self.fill("Username", user);
        self.fill("Login password", password);
        self.press("Save login");
        self.wait(|bench| !bench.words().contains("|Cancel|"));
        self.wait_for(&format!("|{name}|"));
        self.wait_for("Saved, encrypted, on this device.");
    }

    /// Waits until everything on its way is on the disk.
    fn settle(&mut self, disk: &Disk, was: &Values) {
        self.wait(|_| *disk.lock().unwrap() != *was);
        self.wait_for("Saved, encrypted, on this device.");
    }
}

/// What the web app sees in a vault that this page stored.
fn open_as_web(disk: &Disk, passphrase: &str) -> Profile {
    let disk = disk.lock().unwrap();
    let text = |name: &str| std::str::from_utf8(&disk[name]).unwrap();
    let keyring = Keyring::parse(text("keyring")).unwrap();
    let binding = Binding::new("guest", text("guest"));
    let keys = keyring.unlock_passphrase(&binding, passphrase).unwrap();
    let mut profile = Profile::new(binding, keyring, keys, "web");
    for slot in ["vault", "notes", "profile"] {
        let envelope = disk
            .contains_key(slot)
            .then(|| envelope::parse(text(slot)).unwrap());
        profile.load(slot, envelope.as_ref()).unwrap();
    }
    profile
}

fn item(profile: &Profile, slot: &str, name: &str) -> serde_json::Map<String, serde_json::Value> {
    let items = profile.view(slot).unwrap();
    let field = if slot == "notes" { "title" } else { "name" };
    let found = items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item[field] == name)
        .unwrap();
    profile.item(slot, found["id"].as_str().unwrap()).unwrap().clone()
}

#[test]
fn keeps_a_vault() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.make_vault();
    bench.picture("port-vault-empty");
    bench.add_login("itch.io", "fox", "hunter2-hunter2");
    assert!(!bench.words().contains("hunter2"));
    bench.press("Copy password");
    bench.wait_for("|Copied.|");
    assert_eq!(bench.clipboard, "hunter2-hunter2");
    bench.press("Show");
    bench.wait_for("Password: hunter2-hunter2");

    // Changing it without typing a password keeps that.
    bench.press("Edit itch.io");
    bench.fill("Username", "fox-2");
    bench.press("Save login");
    bench.wait_for("fox-2");
    bench.press("Add a login");
    bench.press("Save login");
    bench.wait_for("Give the login a name.");

    bench.press("Add a 2FA code");
    bench.fill("Service", "Mail");
    bench.fill("2FA secret or link", "JBSWY3DPEHPK3PXP");
    bench.key("Enter");
    let account = Account::parse("JBSWY3DPEHPK3PXP", "", "").unwrap();
    bench.wait(|bench| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let code = account.code(now).unwrap();
        bench.words().contains(&format!("{} {}", &code[..3], &code[3..]))
    });

    bench.press("Add a network");
    bench.fill("Network name", "Den net");
    bench.fill("Network password", "insert-coin");
    bench.key("Enter");
    bench.wait_for("|WPA|");
    bench.press("Add a note");
    bench.fill("Note title", "Router");
    let long = "In the attic. ".repeat(1000);
    bench.fill("Note text", &long);
    bench.fill("Tags", "Home, snippet");
    bench.press("Save note");
    bench.wait_for("|home, snippet|");
    bench.wait_for("Saved, encrypted, on this device.");
    bench.picture("port-vault");

    // Nothing readable is on the disk, and the web app's code opens it.
    for value in disk.lock().unwrap().values() {
        let value = String::from_utf8_lossy(value);
        for secret in ["hunter2", "itch.io", "JBSWY3", "Den net", "attic"] {
            assert!(!value.contains(secret));
        }
    }
    let profile = open_as_web(&disk, PASSPHRASE);
    let login = item(&profile, "vault", "itch.io");
    assert_eq!(
        (&login["username"], &login["password"]),
        (&"fox-2".into(), &"hunter2-hunter2".into())
    );
    assert_eq!(item(&profile, "vault", "Den net")["security"], "wpa");
    let note = item(&profile, "notes", "Router");
    assert_eq!(
        (note["body"].as_str(), &note["snippet"]),
        (Some(long.trim()), &true.into())
    );

    // Finding things.
    bench.fill("Search the vault", "attic");
    bench.wait(|bench| !bench.words().contains("itch.io"));
    assert!(bench.words().contains("|Router|"));
    bench.select_all();
    bench.key("Backspace");
    bench.wait_for("|itch.io|");

    // Locking leaves nothing on the page.
    bench.press("Lock");
    bench.wait_for("The keys were wiped from memory.");
    for left in ["itch.io", "fox", "hunter2", "Router", "attic", "Den net", "Mail"] {
        assert!(!bench.words().contains(left), "{left}: {}", bench.words());
    }
    bench.unlock("not this one");
    bench.wait_for("That didn't open it.");
    bench.unlock(PASSPHRASE);
    bench.wait_for("|itch.io|");

    // Deleting asks once more.
    let was = disk.lock().unwrap().clone();
    bench.press("Delete itch.io");
    bench.press("Really delete itch.io?");
    bench.wait(|bench| !bench.words().contains("itch.io"));
    bench.settle(&disk, &was);
    let profile = open_as_web(&disk, PASSPHRASE);
    assert!(!profile.export_docs().to_string().contains("hunter2"));
}

#[test]
fn shows_qr_codes_and_uses_keys() {
    let known = known();
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.make_vault();
    bench.press("Add a network");
    bench.fill("Network name", "Den net");
    bench.press("Save network");
    bench.wait_for("This network has no password saved.");
    bench.fill("Network password", "insert-coin");
    bench.key("Enter");
    bench.wait_for("|WPA|");
    bench.press("QR code");
    bench.wait_for("Scan this with a phone's camera");
    bench.wait(|_| true);
    bench.picture("port-qr");
    bench.press("Close");
    bench.press("Import a key");
    bench.press("Make a new key pair");
    bench.wait_for("Making a key.");
    while !bench.words().contains("Made. Give it a name") {
        bench.page.update().unwrap();
        bench.answer();
        std::thread::sleep(Duration::from_millis(20));
    }
    bench.fill("Key name", "My own");
    let was = disk.lock().unwrap().clone();
    bench.press("Save key");
    bench.settle(&disk, &was);
    let made = item(&open_as_web(&disk, PASSPHRASE), "vault", "My own");
    assert_eq!((&made["bits"], &made["hasPrivate"]), (&4096.into(), &true.into()));
    let was = disk.lock().unwrap().clone();
    bench.press("Delete My own");
    bench.press("Really delete My own?");
    bench.wait(|bench| !bench.words().contains("My own"));
    bench.settle(&disk, &was);
    bench.press("Import a key");
    bench.fill("Key in PEM format", known["rsa"]["private_pem"].as_str().unwrap());
    bench.press("Save key");
    bench.wait_for("|4096 bits|");
    bench.wait_for("Saved, encrypted, on this device.");
    assert_eq!(
        item(&open_as_web(&disk, PASSPHRASE), "vault", "Imported key")["hasPrivate"],
        true
    );
    bench.press("Use");
    bench.wait_for("Key pair, 4096 bits");
    // The key goes with the vault.
    bench.go_to_a("Tab", "Tools");
    bench.key("ArrowRight");
    bench.press("Lock");
    bench.wait_for("The keys were wiped from memory.");
    bench.go_to_a("Tab", "Vault");
    bench.key("ArrowLeft");
    bench.wait_for("The key was forgotten when the vault was locked.");
}

#[test]
fn recovers_and_changes_the_passphrase() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    let code = bench.make_vault();
    bench.add_login("itch.io", "fox", "hunter2-hunter2");

    // Another tab, and one more after the browser was closed.
    let mut other = Bench::with_disk(&disk);
    other.open_vault_tab();
    other.wait_for("|Unlock|");
    other.press("Forgot your passphrase?");
    other.fill("Recovery code", &code);
    let next = "eight Loud herons whistle?";
    other.fill("New passphrase after recovery", next);
    other.fill("Repeat the passphrase after recovery", next);
    let was = disk.lock().unwrap().clone();
    other.key("Enter");
    other.wait_for("Your recovery code");
    assert!(!other.words().contains(&code));
    other.wait(|_| {
        let now = disk.lock().unwrap();
        ["keyring", "vault"].iter().all(|name| now[*name] != was[*name])
    });
    assert_eq!(
        item(&open_as_web(&disk, next), "vault", "itch.io")["username"],
        "fox"
    );

    // The first tab has old keys, so it must not write with them.
    let now = disk.lock().unwrap().clone();
    bench.press("Add a login");
    bench.fill("Login name", "lost");
    bench.press("Save login");
    bench.wait_for("The passphrase was changed in another tab.");
    assert_eq!(*disk.lock().unwrap(), now);
    bench.unlock(PASSPHRASE);
    bench.wait_for("That didn't open it.");
    bench.unlock(next);
    bench.wait_for("|itch.io|");

    bench.press("Change the passphrase");
    bench.fill("Passphrase now", "wrong");
    bench.fill("Next passphrase", PASSPHRASE);
    bench.fill("Repeat the next passphrase", PASSPHRASE);
    bench.key("Enter");
    bench.wait_for("That isn't your passphrase now.");
    bench.fill("Passphrase now", next);
    bench.press("Change");
    bench.wait_for("Your recovery code");
    bench.wait(|_| {
        disk.lock().unwrap()["keyring"] != now["keyring"] && disk.lock().unwrap()["vault"] != now["vault"]
    });
    open_as_web(&disk, PASSPHRASE);
}

#[test]
fn two_tabs_keep_what_both_add() {
    let disk = Disk::default();
    let mut one = Bench::with_disk(&disk);
    one.make_vault();
    let mut two = Bench::with_disk(&disk);
    two.open_vault_tab();
    two.wait_for("|Unlock|");
    two.unlock(PASSPHRASE);
    two.wait_for("No logins yet.");
    one.add_login("first", "a", "password one");
    two.add_login("second", "b", "password two");
    two.wait_for("|first|");
    one.add_login("third", "c", "password three");
    one.wait_for("|second|");
    let profile = open_as_web(&disk, PASSPHRASE);
    for name in ["first", "second", "third"] {
        item(&profile, "vault", name);
    }
}

#[test]
fn moves_things_in_and_out() {
    let folder = tempfile::tempdir().unwrap();
    let csv = folder.path().join("export.csv");
    fs::write(
        &csv,
        "name,url,username,password\nForum,https://forum.test/a,fox,pw-of-forum\n",
    )
    .unwrap();
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.make_vault();
    bench.choose_files("Choose an export", &[&csv]);
    bench.press("Look at it");
    bench.wait_for("Found 1 login and 0 2FA codes.");
    assert!(!bench.words().contains("pw-of-forum"));
    bench.press("Import");
    bench.wait_for("fox, forum.test");
    bench.wait_for("Saved, encrypted, on this device.");
    bench.choose_files("Choose an export", &[&csv]);
    bench.press("Look at it");
    bench.wait_for("Nothing new was found.");
    bench.press("Cancel import");

    bench.press("Export a backup");
    bench.fill("Backup password", "short");
    bench.press("Export");
    bench.wait_for("10 or more characters");
    bench.fill("Backup password", "a backup password");
    bench.fill("Repeat the backup password", "a backup password");
    bench.key("Enter");
    bench.wait(|bench| bench.download.is_some());
    let ask = bench.download.take().unwrap();
    let ask = bench.page.allow(ask).unwrap();
    let Wish::Download(file) = &ask.wish else { panic!() };
    assert!(
        file.name.starts_with("paccrypt-20") && file.name.ends_with(".pacbackup"),
        "{}",
        file.name
    );
    let data = file.data.clone();
    bench.page.downloaded(&ask, Ok(()));
    bench.wait_for("Backup saved.");
    let restored = backup::import(&data, "a backup password").unwrap();
    assert!(restored.docs.to_string().contains("pw-of-forum"));

    // Into another vault that already has something.
    let path = folder.path().join(&file.name);
    fs::write(&path, &data).unwrap();
    let disk = Disk::default();
    let mut other = Bench::with_disk(&disk);
    other.make_vault();
    other.add_login("itch.io", "owl", "hunter2-hunter2");
    other.press("Restore a backup");
    other.choose_files("Choose a backup", &[&path]);
    other.fill("Password of the backup", "wrong");
    other.key("Enter");
    other.wait_for("Wrong password or key, or the data was changed.");
    let was = disk.lock().unwrap().clone();
    other.fill("Password of the backup", "a backup password");
    other.key("Enter");
    other.wait_for("Restored.");
    other.settle(&disk, &was);
    let profile = open_as_web(&disk, PASSPHRASE);
    assert_eq!(item(&profile, "vault", "Forum")["password"], "pw-of-forum");
    item(&profile, "vault", "itch.io");
}

#[test]
fn says_when_a_change_is_not_saved() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.make_vault();
    disk.lock()
        .unwrap()
        .insert("other".into(), vec![0; 1024 * 1024 - 3000]);
    let was = disk.lock().unwrap().clone();
    bench.press("Add a note");
    bench.fill("Note title", "Big");
    let words: String = (0..3000_u32)
        .map(|at| format!("{:x} ", at.wrapping_mul(2_654_435_761)))
        .collect();
    bench.fill("Note text", &words);
    bench.press("Save note");
    bench.wait_for("Not saved. There is no room for it");
    assert_eq!(*disk.lock().unwrap(), was);
    // Once there is room, the next change takes this one along.
    disk.lock().unwrap().remove("other");
    bench.add_login("itch.io", "fox", "hunter2-hunter2");
    let profile = open_as_web(&disk, PASSPHRASE);
    assert_eq!(
        item(&profile, "notes", "Big")["body"].as_str(),
        Some(words.trim())
    );
}

#[test]
fn keeps_the_generators_password() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.press("Save to vault");
    bench.press("Open the vault");
    bench.wait_for("Make a vault");
    bench.go_to_a("Tab", "Vault");
    bench.key("ArrowLeft");
    bench.wait_for("Password generator");
    let words = bench.words();
    let made = words
        .split('|')
        .find(|word| word.len() == 20 && !word.contains(' '))
        .unwrap()
        .to_owned();
    bench.go_to_a("Tab", "Tools");
    bench.key("ArrowRight");
    bench.make_vault_from_form();
    bench.wait_for("The password from the generator is filled in.");
    bench.fill("Login name", "new one");
    bench.press("Save login");
    bench.wait(|bench| !bench.words().contains("|Cancel|"));
    bench.wait_for("Saved, encrypted, on this device.");
    let login = item(&open_as_web(&disk, PASSPHRASE), "vault", "new one");
    assert_eq!(
        (&login["password"], &login["source"]),
        (&made.into(), &"generator".into())
    );
}

/// Takes over a minute: `cargo test -- --ignored`.
#[test]
#[ignore = "slow"]
fn locks_by_itself() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.make_vault();
    bench.add_login("itch.io", "fox", "hunter2-hunter2");
    bench.go_to("Lock without use after");
    bench.key("Home");
    bench.key("Enter");
    bench.wait_for("1 minute");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(35) {
        bench.wait(|_| true);
        std::thread::sleep(Duration::from_millis(100));
    }
    bench.wait_for("This locks soon.");
    // Doing anything starts the minute again.
    bench.fill("Search the vault", "itch");
    bench.wait(|bench| !bench.words().contains("This locks soon."));
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(50) {
        bench.wait(|_| true);
        std::thread::sleep(Duration::from_millis(100));
        assert!(bench.words().contains("|itch.io|"));
    }
    bench.wait_for("Locked after 1 min without use.");
    assert!(!bench.words().contains("itch.io"));
}

impl Bench {
    /// The number that comes after some words, or right after their end.
    #[track_caller]
    fn number_after(&self, words: &str) -> u32 {
        let all = self.words();
        let (_, rest) = all
            .split_once(words)
            .unwrap_or_else(|| panic!("no {words}: {all}"));
        let rest = rest.trim_start_matches('|');
        let end = rest.find(|letter: char| !letter.is_ascii_digit());
        rest[..end.unwrap_or(rest.len())].parse().unwrap()
    }

    fn go_to_share(&mut self) {
        self.go_to_a("Tab", "Vault");
        self.key("ArrowRight");
        self.wait_for("Make a share");
    }

    /// The text of an element that starts in some way.
    fn word(&self, starts: &str) -> String {
        let words = self.words();
        let found = words.split('|').find(|word| word.starts_with(starts));
        found.unwrap_or_else(|| panic!("no {starts}: {words}")).to_owned()
    }

    fn fill_share_passwords(&mut self) {
        self.fill("Pickup password", "pickup-pw");
        self.fill("Encryption password", "encryption-pw");
    }

    /// Makes the share that the form describes, and returns its release code.
    fn make_share(&mut self) -> String {
        self.press("Make the share");
        self.wait_for(" is ready");
        self.wait_for("Saved, encrypted, on this device.");
        let id = self.word("Share PS-").split(' ').nth(1).unwrap().to_owned();
        self.press(&format!("Show release code for {id}"));
        let is_code = |word: &str| word.len() == 11 && word.as_bytes()[5] == b'-';
        self.wait(|bench| bench.words().split('|').any(is_code));
        let words = self.words();
        words.split('|').find(|word| is_code(word)).unwrap().to_owned()
    }

    fn use_pickup_password(&mut self) {
        self.go_to("Pickup password from the sender");
        self.select_all();
        self.page.insert_text("pickup-pw").unwrap();
        self.key("Enter");
    }

    fn use_encryption_password(&mut self) {
        self.go_to("Encryption password from the sender");
        self.select_all();
        self.page.insert_text("encryption-pw").unwrap();
        self.key("Enter");
    }
}

#[test]
fn shares_a_message() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.go_to_a("Tab", "Tools");
    bench.key("ArrowRight");
    bench.go_to_share();
    bench.fill_share_passwords();
    bench.press("Make the share");
    bench.wait_for("Open your vault first.");
    bench.go_to_a("Tab", "Share");
    bench.key("ArrowLeft");
    bench.press("Open the vault");
    bench.wait_for("Make a vault");
    bench.make_vault_from_form();
    bench.wait_for("Saved, encrypted, on this device.");
    bench.go_to_share();
    bench.choose("Files", "ArrowRight");
    bench.fill("Message to share", "Meet at *noon*");
    bench.fill("Your name for the share", "for Ada");
    bench.go_to("Asks for an authenticator code too. Only their browser checks it, so a changed browser could skip it.");
    bench.key(" ");
    bench.picture("port-share");
    let code = bench.make_share();
    bench.picture("port-share-made");
    let link = bench.word("quilt://");
    let text = link.split_once('#').unwrap().1.to_owned();
    assert!(!link.contains(&code) && !link.contains(&code.replace('-', "")));

    // The web app opens it with the same code.
    let data = pacshare::from_link_fragment(&text).unwrap();
    let opened = pacshare::open_meta(&data, "pickup-pw").unwrap();
    assert!(opened.meta.totp && opened.meta.release && opened.meta.expires > 0);
    assert!(opened.decrypt(&data, "encryption-pw", None).is_err());
    let message = opened.decrypt(&data, "encryption-pw", Some(&code)).unwrap();
    assert_eq!(message.as_slice(), b"Meet at *noon*");
    let secret = opened.meta.totp_secret.clone().unwrap();

    // Someone who opens the link in Quilt.
    let mut other = Bench::at(Some(text));
    other.disk = Some(Disk::default());
    // The keyboard is there already.
    other.wait(|bench| {
        let tree = bench.page.view().describe();
        let focused = tree.nodes.iter().find(|(id, _)| *id == tree.focus);
        focused.unwrap().1.label() == Some("Pickup password from the sender")
    });
    other.picture("port-pickup-link");
    other.page.insert_text("wrong").unwrap();
    other.key("Enter");
    other.wait_for("That pickup password didn't work.");
    other.use_pickup_password();
    other.wait_for("|A message|");
    other.press("Continue with codes");
    other.wait_for("A release code has 10 characters");
    other.fill("Release code from the sender", &code.to_lowercase());
    other.fill("Authenticator code from the sender", "000000");
    other.press("Continue with codes");
    other.wait_for("That authenticator code is wrong or too old.");
    let account = Account::parse(&secret, "", "").unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    other.fill("Authenticator code from the sender", &account.code(now).unwrap());
    other.key("Enter");
    other.use_encryption_password();
    other.wait_for("|Meet at *noon*|");
    other.picture("port-pickup");
    other.press("Start over");
    other.wait(|bench| !bench.words().contains("noon"));

    // Its passwords are in the vault until it is revoked.
    assert!(
        open_as_web(&disk, PASSPHRASE)
            .export_docs()
            .to_string()
            .contains("encryption-pw")
    );
    let id = bench.word("Share PS-").split(' ').nth(1).unwrap().to_owned();
    bench.press(&format!("Revoke for {id}"));
    bench.press(&format!("Revoke for {id}"));
    bench.wait_for("|revoked|");
    let was = disk.lock().unwrap().clone();
    bench.wait(|_| true);
    if bench.words().contains("Saving...") {
        bench.settle(&disk, &was);
    }
    let kept = open_as_web(&disk, PASSPHRASE).export_docs().to_string();
    assert!(!kept.contains("encryption-pw") && !kept.contains(&code));
}

#[test]
fn shares_files() {
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name);
    let data: Vec<u8> = (0..700_000_u32).map(|at| (at / 3) as u8).collect();
    fs::write(path("one.bin"), &data).unwrap();
    fs::write(path("two.txt"), "the second").unwrap();
    let mut bench = Bench::with_disk(&Disk::default());
    bench.make_vault();
    bench.go_to_share();
    bench.press("Make up both");
    bench.wait_for("Both passwords are made up.");
    bench.press("Make the share");
    bench.wait_for("Choose a file to share.");
    bench.choose_files("Choose files to share", &[&path("one.bin"), &path("two.txt")]);
    bench.fill_share_passwords();
    let code = bench.make_share();
    bench.wait_for("It is too long for a link");
    bench.press("Save .pacshare file");
    let share = bench.take_download();
    assert!(share.0.starts_with("PS-") && share.0.ends_with(".pacshare"));
    bench.wait_for("Send the file any way you like.");
    fs::write(path("share.pacshare"), &share.1).unwrap();

    let mut other = Bench::with_disk(&Disk::default());
    other.open_vault_tab();
    other.go_to_share();
    other.choose_files("Or choose a .pacshare file", &[&path("share.pacshare")]);
    other.use_pickup_password();
    other.wait_for("Several files: 2 files");
    other.fill("Release code from the sender", &code);
    other.key("Enter");
    other.fill("Encryption password from the sender", "wrong one");
    other.key("Enter");
    other.wait_for("Check the encryption password, and the release code.");
    other.use_encryption_password();
    other.wait_for("Opened. Nothing of it is stored here.");
    other.press("Save two.txt");
    assert_eq!(
        other.take_download(),
        ("two.txt".to_owned(), b"the second".to_vec())
    );
    other.press("Save one.bin");
    assert_eq!(other.take_download(), ("one.bin".to_owned(), data));
}

#[test]
fn shares_entries_of_the_vault() {
    let mut bench = Bench::with_disk(&Disk::default());
    bench.make_vault();
    bench.add_login("itch.io", "fox", "hunter2-hunter2");
    bench.press("Share itch.io");
    bench.wait_for("From your vault: |itch.io");
    bench.fill_share_passwords();
    let code = bench.make_share();
    let login = bench.word("quilt://");

    // Into the vault of someone else.
    let disk = Disk::default();
    let mut other = Bench::with_disk(&disk);
    other.make_vault();
    other.go_to_share();
    other.fill("PacShare link", &login);
    other.key("Enter");
    other.use_pickup_password();
    other.wait_for("|Login|");
    assert!(!other.words().contains("itch.io"));
    other.fill("Release code from the sender", &code);
    other.key("Enter");
    other.use_encryption_password();
    other.wait_for("Username: fox");
    assert!(!other.words().contains("hunter2"));
    other.press("Copy shared password");
    other.wait_for("|Copied.|");
    assert_eq!(other.clipboard, "hunter2-hunter2");
    let was = disk.lock().unwrap().clone();
    other.press("Save to my vault");
    other.wait_for("It is in your vault now.");
    other.wait(|_| *disk.lock().unwrap() != was);
    let profile = open_as_web(&disk, PASSPHRASE);
    assert_eq!(item(&profile, "vault", "itch.io")["password"], "hunter2-hunter2");

    // A 2FA code goes along for some minutes only, without its secret.
    bench.go_to_a("Tab", "Share");
    bench.key("ArrowLeft");
    bench.press("Add a 2FA code");
    bench.fill("Service", "Mail");
    bench.fill("2FA secret or link", "JBSWY3DPEHPK3PXP");
    bench.key("Enter");
    bench.press("Share Mail");
    bench.wait_for("From your vault: |Mail");
    bench.fill_share_passwords();
    let code = bench.make_share();
    let text = bench.word("quilt://").split_once('#').unwrap().1.to_owned();
    let data = pacshare::from_link_fragment(&text).unwrap();
    let opened = pacshare::open_meta(&data, "pickup-pw").unwrap();
    let inside = opened.decrypt(&data, "encryption-pw", Some(&code)).unwrap();
    assert!(!String::from_utf8_lossy(&inside).contains("JBSWY3"));
    other.press("Start over");
    other.fill("PacShare link", &text);
    other.key("Enter");
    other.use_pickup_password();
    other.fill("Release code from the sender", &code);
    other.key("Enter");
    other.use_encryption_password();
    other.wait_for("new code in ");
    let account = Account::parse("JBSWY3DPEHPK3PXP", "", "").unwrap();
    other.wait(|bench| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let code = account.code(now).unwrap();
        bench.words().contains(&format!("{} {}", &code[..3], &code[3..]))
    });

    // Too long for an address of a page, so it is text to paste.
    bench.press("Make another");
    bench.choose("Files", "ArrowRight");
    let long: String = (0..400_u64).map(|at| format!("{} ", at * at * 7919)).collect();
    bench.fill("Message to share", &long);
    bench.fill_share_passwords();
    bench.make_share();
    assert!(!bench.words().contains("quilt://"));
    let text = bench.word("ps1.");
    assert!(text.len() > 1024);
    other.press("Start over");
    other.fill("PacShare link", &format!("https://paccrypt.example/#{text}"));
    other.key("Enter");
    other.use_pickup_password();
    other.wait_for("|A message|");
}

#[test]
fn plays_bit_heist() {
    let disk = Disk::default();
    let mut bench = Bench::with_disk(&disk);
    bench.go_to_a("Tab", "Tools");
    for _ in 0..3 {
        bench.key("ArrowRight");
    }
    bench.wait_for("Grab every bit");
    bench.picture("port-arcade");
    bench.press("Play");
    let board = "Bit Heist. Arrow keys or W, A, S and D to move, P to pause.";
    let is_playing = |bench: &Bench| {
        let tree = bench.page.view().describe();
        let mut nodes = tree.nodes.iter();
        nodes.any(|(id, node)| *id == tree.focus && node.label() == Some(board))
    };
    bench.wait(is_playing);
    bench.key("ArrowLeft");
    bench.wait(|bench| bench.number_after("Score ") >= 50);
    bench.picture("port-arcade-game");

    // Leaving the maze pauses the game, and steering goes on with it.
    bench.go_to("Left");
    bench.wait_for("|Paused.");
    let score = bench.number_after("Score ");
    for _ in 0..20 {
        bench.wait(|_| true);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(bench.number_after("Score "), score);
    bench.press("Right");
    bench.wait(is_playing);
    bench.wait(|bench| !bench.words().contains("Paused."));
    bench.key("p");
    bench.wait_for("|Paused.");
    bench.press("End run");
    bench.wait_for("|New best: ");
    let best = bench.number_after("Your best: ");
    assert!(best >= score);
    assert!(disk.lock().unwrap().is_empty());
    bench.press("Keep my best score on this device");
    bench.wait(|_| !disk.lock().unwrap().is_empty());
    bench.wait(|bench| !bench.words().contains("Keep my best"));

    // The vault finds it later, and leaves it there.
    let mut again = Bench::with_disk(&disk);
    again.make_vault();
    again.go_to_a("Tab", "Vault");
    again.key("ArrowRight");
    again.key("ArrowRight");
    again.wait_for(&format!("Your best: {best}"));
    let kept = disk.lock().unwrap()["arcade-best"].clone();
    assert_eq!(kept, best.to_string().into_bytes());

    // A new game starts from nothing.
    bench.press("Play again");
    bench.wait(is_playing);
    bench.wait(|bench| bench.number_after("Score ") == 0);
}
