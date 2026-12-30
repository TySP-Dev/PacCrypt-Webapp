//! Builds the port and uses it as a visitor would, in Quilt Lite.

#![allow(clippy::unwrap_used)]

use std::{
    collections::HashMap,
    fs,
    io::Cursor,
    net::SocketAddr,
    path::Path,
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use paccrypt_core::{Algorithm, engine, stream::StreamDecryptor, totp::Account, util::unb64};
use quilt_engine::{Ask, Choosing, KeyPress, News, OpenFile, Viewport, Wish};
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
}

impl Bench {
    fn new() -> Self {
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
            ..Settings::default()
        };
        let lite = Lite::new(settings).unwrap();
        let path = SitePath::from_decoded("/index.quilt").unwrap();
        let address = Address::new(site, path);
        let page = lite.open(address, VIEWPORT, Arc::new(|| {})).unwrap();
        let mut bench = Self {
            _runtime: runtime,
            _lite: lite,
            page,
            choosing: None,
        };
        bench.wait(|bench| bench.words().contains(" bits") && !bench.words().contains("~ 0 bits"));
        bench
    }

    fn wait(&mut self, until: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        loop {
            self.page.update().unwrap();
            self.hear_news();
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
    fn go_to(&mut self, name: &str) {
        self.go_to_a("", name);
    }

    /// The same for one kind of control.
    fn go_to_a(&mut self, role: &str, name: &str) {
        for _ in 0..200 {
            self.key("Tab");
            let tree = self.page.view().describe();
            let mut nodes = tree.nodes.iter();
            let (_, node) = nodes.find(|(id, _)| *id == tree.focus).unwrap();
            let is_role = role.is_empty() || format!("{:?}", node.role()) == role;
            if is_role && node.label() == Some(name) {
                return;
            }
        }
        panic!("there is no {name}: {}", self.words());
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

    fn press(&mut self, name: &str) {
        self.go_to_a("Button", name);
        self.key("Enter");
    }

    fn wait_for(&mut self, words: &str) {
        self.wait(|bench| bench.words().contains(words));
    }

    /// Says yes to the next thing that the page asks the visitor.
    fn allow(&mut self) {
        assert!(self.allow_for_app().is_none());
    }

    /// The same for something that the browser has to do itself.
    fn allow_for_app(&mut self) -> Option<Ask> {
        let start = Instant::now();
        loop {
            self.page.update().unwrap();
            if let Some(ask) = self.page.take_asks().pop() {
                return self.page.allow(ask);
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
