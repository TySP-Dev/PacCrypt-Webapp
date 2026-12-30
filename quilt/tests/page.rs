//! Builds the port and uses it as a visitor would, in Quilt Lite.

#![allow(clippy::unwrap_used)]

use std::{
    collections::HashMap,
    fs,
    io::Cursor,
    net::SocketAddr,
    path::Path,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use quilt_engine::{KeyPress, Viewport};
use quilt_lite::{Lite, Page, Settings};
use quilt_names::{Address, SiteKey, SitePath};
use quilt_net::{Content, MediaType, Network, Refusal, Server, Site, SiteSecret};
use tokio::runtime::Runtime;

/// Longer than anything here should take, even on a busy computer.
const PATIENCE: Duration = Duration::from_secs(120);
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
        };
        bench.wait(|bench| bench.words().contains(" bits") && !bench.words().contains("~ 0 bits"));
        bench
    }

    fn wait(&mut self, until: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        loop {
            self.page.update().unwrap();
            if until(self) {
                break;
            }
            self.page.begin_frame().unwrap();
            assert!(start.elapsed() < PATIENCE, "{}", self.words());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            self.page
                .take_news()
                .iter()
                .filter(|news| format!("{news:?}").contains("Problem"))
                .count(),
            0
        );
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
        for _ in 0..200 {
            self.key("Tab");
            let tree = self.page.view().describe();
            let mut nodes = tree.nodes.iter();
            if nodes.any(|(id, node)| *id == tree.focus && node.label() == Some(name)) {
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
