//! Support for the integration tests: starts the real `kubernetes-cedar-authorizer` binary over TLS and
//! talks to it with `reqwest`.
//!
//! The server binds `0.0.0.0:$PORT` (that is what the binary does today), so the port is reachable from
//! other machines while a test runs. The certificate is a throwaway made with `rcgen` for each server.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// The schema the case files use unless one sits beside them, and the fixture of the contract tests.
pub const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/localdev/mount/e2e.cedarschema"
);
const SIMPLE_SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/testfiles/simple.cedarschema"
);
const SIMPLE_POLICIES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testfiles/simple.cedar");

static NEXT: AtomicU32 = AtomicU32::new(0);

pub struct Server {
    child: Child,
    port: u16,
    client: reqwest::blocking::Client,
}

impl Server {
    /// Starts the binary with the policies and schema of `tests/testfiles/simple`, plus `extra_env`.
    pub fn start(extra_env: &[(&str, &str)]) -> Server {
        Server::start_with(
            Path::new(SIMPLE_SCHEMA),
            Path::new(SIMPLE_POLICIES),
            extra_env,
        )
    }

    /// Starts the binary with a schema and a policy file, plus `extra_env`.
    pub fn start_with(schema: &Path, policies: &Path, extra_env: &[(&str, &str)]) -> Server {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "server-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("server.crt"), dir.join("server.key"));
        let ca = make_certificate(&cert, &key);
        let client = reqwest::blocking::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap();

        // Bind and drop to find a free port. Another process can take it before the server binds, so retry.
        let mut last = String::new();
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_kubernetes-cedar-authorizer"));
            cmd.env("PORT", port.to_string())
                .env("TLS_CERT_PATH", &cert)
                .env("TLS_KEY_PATH", &key)
                .env("CEDAR_SCHEMA_FILE", schema)
                .env("CEDAR_POLICY_FILE", policies)
                .env_remove("AUTHORIZATION_RESPONSE_TYPE")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            let child = cmd.spawn().expect("the server binary starts");
            let mut server = Server {
                child,
                port,
                client: client.clone(),
            };
            match server.wait_ready() {
                Ok(()) => return server,
                Err(e) => last = e,
            }
        }
        panic!("the server did not start: {last}");
    }

    fn wait_ready(&mut self) -> Result<(), String> {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(format!("the server exited with {status}"));
            }
            if matches!(self.request("GET", "/readyz", None), Ok((200, _))) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("the server was not ready after 10s".into())
    }

    /// Returns the HTTP status and the body.
    pub fn get(&self, path: &str) -> (u16, String) {
        self.request("GET", path, None).unwrap()
    }

    pub fn post(&self, path: &str, body: &str) -> (u16, String) {
        self.request("POST", path, Some(body)).unwrap()
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let url = format!("https://127.0.0.1:{}{path}", self.port);
        let mut request = self.client.request(method.parse().unwrap(), url);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().map_err(|e| e.to_string())?;
        let code = response.status().as_u16();
        Ok((code, response.text().map_err(|e| e.to_string())?))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Writes a self-signed certificate for `localhost` and 127.0.0.1 and its key, and returns the certificate as PEM.
fn make_certificate(cert: &Path, key: &Path) -> String {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let pem = certified.cert.pem();
    std::fs::write(cert, &pem).unwrap();
    std::fs::write(key, certified.key_pair.serialize_pem()).unwrap();
    pem
}
