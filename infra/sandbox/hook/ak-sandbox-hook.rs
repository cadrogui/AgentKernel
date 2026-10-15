//! Ejecutable de hooks del sandbox (E3-S6, ADR-0034 §5, ADR-0046).
//!
//! Binario estático, solo `std`: la imagen lo compila con el `rustc` del snapshot de Debian
//! (sin crates.io) y el host lo compila como `[[bin]]` de `ak-supervisor` para los tests.
//! No lee el entorno: decide igual con `PATH` vacío y `HOME` inexistente (L-210).
//!
//! Subcomandos:
//! - `read-guard --max-lines <n>`: hook PreToolUse de `Read`. Bloquea la lectura que traería
//!   más de `n` líneas sin `offset`/`limit` que la acoten.
//! - `version`: imprime la versión (la usa el worker al arrancar para probar que la imagen
//!   trae el hook).
//!
//! Contrato con la CLI: decide con `permissionDecision: "deny"` en stdout y código 0; pasa sin
//! salida y código 0. Cualquier falla propia (stdin que no llega, JSON roto, archivo que no se
//! puede medir, tiempo agotado) es un `deny`: falla cerrado. Un error de uso sale con 2, que la
//! CLI también trata como bloqueo.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const VERSION: &str = "1";
/// Prefijo del motivo: el worker lo busca en el `tool_result` para contar bloqueos.
const MARKER: &str = "ak-read-guard:";
/// Espera máxima del payload completo por stdin (la CLI puede no cerrarlo, L-210).
const STDIN_TIMEOUT: Duration = Duration::from_millis(2000);
/// Tope total de la decisión: pasado esto, deniega y sale.
const DECISION_TIMEOUT: Duration = Duration::from_millis(5000);
const MAX_PAYLOAD: usize = 1 << 20;
/// Tope de bytes que se leen para contar líneas: más allá, el conteo es "al menos".
const MAX_COUNT_BYTES: u64 = 64 << 20;
/// Formatos que `Read` no devuelve por líneas: `offset`/`limit` no aplican.
const EXEMPT_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "bmp", "pdf", "ipynb"];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::panic::set_hook(Box::new(|_| {
        let _ = writeln!(std::io::stderr(), "{MARKER} falla interna del hook");
        std::process::exit(2);
    }));
    match args.first().map(String::as_str) {
        Some("version") => println!("ak-sandbox-hook {VERSION}"),
        Some("read-guard") => match parse_max_lines(&args[1..]) {
            Some(max) => read_guard(max),
            None => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "uso: ak-sandbox-hook read-guard --max-lines <n> | version"
    );
    std::process::exit(2);
}

fn parse_max_lines(args: &[String]) -> Option<u64> {
    match args {
        [flag, n] if flag == "--max-lines" => n.parse().ok().filter(|n| *n > 0),
        _ => None,
    }
}

fn read_guard(max_lines: u64) -> ! {
    let started = Instant::now();
    std::thread::spawn(move || {
        std::thread::sleep(DECISION_TIMEOUT.saturating_sub(started.elapsed()));
        deny("el hook no decidió a tiempo; reintentá la lectura con offset y limit");
    });
    let payload = match read_payload() {
        Ok(p) => p,
        Err(reason) => deny(&reason),
    };
    match decide(&payload, max_lines) {
        Decision::Allow => std::process::exit(0),
        Decision::Deny(reason) => deny(&reason),
    }
}

fn deny(reason: &str) -> ! {
    let reason = format!("{MARKER} {reason}");
    let out = format!(
        "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":{}}}}}\n",
        json_string(&reason)
    );
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
    std::process::exit(0);
}

/// Lee stdin en otro hilo y termina en cuanto hay un objeto JSON completo, sin esperar EOF.
fn read_payload() -> Result<Json, String> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let deadline = Instant::now() + STDIN_TIMEOUT;
    let mut data = Vec::new();
    let mut scan = Scanner::default();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(chunk) => {
                let from = data.len();
                data.extend_from_slice(&chunk);
                if data.len() > MAX_PAYLOAD {
                    return Err("payload del hook demasiado grande".to_owned());
                }
                if let Some(end) = scan.feed(&data[from..]) {
                    return parse(&data[..from + end]);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return parse(&data),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("no llegó el evento del hook por stdin a tiempo".to_owned());
            }
        }
    }
}

fn parse(data: &[u8]) -> Result<Json, String> {
    let text = std::str::from_utf8(data).map_err(|_| "evento del hook sin UTF-8 válido")?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0).ok_or("evento del hook con JSON inválido")?;
    p.ws();
    if p.i != p.s.len() {
        return Err("evento del hook con JSON inválido".to_owned());
    }
    Ok(v)
}

/// Detecta el fin del primer objeto JSON de nivel superior (profundidad de llaves fuera de
/// strings).
#[derive(Default)]
struct Scanner {
    depth: u32,
    started: bool,
    in_str: bool,
    escaped: bool,
    pos: usize,
}

impl Scanner {
    /// Devuelve el largo del prefijo que cierra el objeto, relativo al inicio del chunk.
    fn feed(&mut self, chunk: &[u8]) -> Option<usize> {
        for (i, &b) in chunk.iter().enumerate() {
            self.pos += 1;
            if self.in_str {
                match (self.escaped, b) {
                    (true, _) => self.escaped = false,
                    (false, b'\\') => self.escaped = true,
                    (false, b'"') => self.in_str = false,
                    _ => {}
                }
                continue;
            }
            match b {
                b'"' => self.in_str = true,
                b'{' | b'[' => {
                    self.started = true;
                    self.depth += 1;
                }
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    if self.started && self.depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }
}

#[derive(Debug)]
enum Decision {
    Allow,
    Deny(String),
}

fn decide(payload: &Json, max_lines: u64) -> Decision {
    if payload.get("tool_name").and_then(Json::as_str) != Some("Read") {
        return Decision::Allow;
    }
    let Some(input) = payload.get("tool_input") else {
        return Decision::Deny("evento de Read sin tool_input".to_owned());
    };
    let Some(file) = input.get("file_path").and_then(Json::as_str) else {
        return Decision::Deny("evento de Read sin file_path".to_owned());
    };
    let offset = input.get("offset").and_then(Json::as_count);
    let limit = input.get("limit").and_then(Json::as_count);
    if limit.is_some_and(|l| l <= max_lines) {
        return Decision::Allow;
    }
    let path = resolve(file, payload.get("cwd").and_then(Json::as_str));
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXEMPT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
    {
        return Decision::Allow;
    }
    // `symlink_metadata` no: `Read` sigue enlaces, y lo que importa es lo que va a leer.
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => return Decision::Deny(format!("no se pudo medir {file}: {e}")),
    };
    if !meta.is_file() {
        return Decision::Deny(format!("{file} no es un archivo regular"));
    }
    let (total, exact) = match count_lines(&path) {
        Ok(c) => c,
        Err(e) => return Decision::Deny(format!("no se pudo medir {file}: {e}")),
    };
    let start = offset.unwrap_or(1).max(1);
    let rest = total.saturating_sub(start - 1);
    let effective = limit.map_or(rest, |l| l.min(rest));
    if exact && effective <= max_lines {
        return Decision::Allow;
    }
    let lines = if exact {
        format!("{total} líneas")
    } else {
        format!("más de {total} líneas")
    };
    Decision::Deny(format!(
        "{file} tiene {lines} ({} bytes) y esta lectura traería {}{effective}; el tope por lectura de este rol es {max_lines}. \
         Leé por tramos con offset y limit (p. ej. offset={start}, limit={max_lines}) o buscá lo que necesitás con `rg -n '<patrón>' {file}`.",
        meta.len(),
        if exact { "" } else { "más de " },
    ))
}

fn resolve(file: &str, cwd: Option<&str>) -> PathBuf {
    let p = Path::new(file);
    match cwd {
        Some(cwd) if p.is_relative() => Path::new(cwd).join(p),
        _ => p.to_path_buf(),
    }
}

/// Líneas del archivo como las numera `Read`: una última línea sin `\n` también cuenta.
/// Devuelve `(líneas, exacto)`; no es exacto si pasó [`MAX_COUNT_BYTES`].
fn count_lines(path: &Path) -> std::io::Result<(u64, bool)> {
    let mut f = File::open(path)?.take(MAX_COUNT_BYTES + 1);
    let mut buf = vec![0u8; 64 * 1024];
    let (mut lines, mut read, mut last) = (0u64, 0u64, b'\n');
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        lines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        last = buf[n - 1];
    }
    if last != b'\n' {
        lines += 1;
    }
    Ok((lines, read <= MAX_COUNT_BYTES))
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Num(f64),
    Str(String),
    Arr,
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Entero positivo (número o texto numérico). `null` o un valor inválido cuentan como
    /// ausentes: la lectura queda sin acotar, que es lo más estricto.
    fn as_count(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 1.0 && n.fract() == 0.0 && *n < 1e15 => Some(*n as u64),
            Json::Str(s) => s.trim().parse().ok().filter(|n| *n > 0),
            _ => None,
        }
    }
}

const MAX_DEPTH: u32 = 64;

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self
            .s
            .get(self.i)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> Option<()> {
        self.s
            .get(self.i..self.i + lit.len())
            .filter(|s| *s == lit)?;
        self.i += lit.len();
        Some(())
    }

    fn value(&mut self, depth: u32) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        match *self.s.get(self.i)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::Str),
            b't' => self.eat(b"true").map(|_| Json::Bool),
            b'f' => self.eat(b"false").map(|_| Json::Bool),
            b'n' => self.eat(b"null").map(|_| Json::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: u32) -> Option<Json> {
        self.i += 1;
        let mut fields = Vec::new();
        self.ws();
        if self.eat(b"}").is_some() {
            return Some(Json::Obj(fields));
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            self.eat(b":")?;
            let v = self.value(depth + 1)?;
            fields.push((key, v));
            self.ws();
            if self.eat(b",").is_some() {
                continue;
            }
            self.eat(b"}")?;
            return Some(Json::Obj(fields));
        }
    }

    fn array(&mut self, depth: u32) -> Option<Json> {
        self.i += 1;
        self.ws();
        if self.eat(b"]").is_some() {
            return Some(Json::Arr);
        }
        loop {
            self.value(depth + 1)?;
            self.ws();
            if self.eat(b",").is_some() {
                continue;
            }
            self.eat(b"]")?;
            return Some(Json::Arr);
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.i;
        while self
            .s
            .get(self.i)
            .is_some_and(|b| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        let first = *text.as_bytes().first()?;
        if !(first == b'-' || first.is_ascii_digit()) {
            return None;
        }
        text.parse().ok().map(Json::Num)
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = std::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
        self.i += 4;
        u32::from_str_radix(h, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b"\"")?;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self
                .s
                .get(self.i)
                .is_some_and(|b| *b != b'"' && *b != b'\\' && *b >= 0x20)
            {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).ok()?);
            match *self.s.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b"\\u")?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(c)?);
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(input: &str) -> Json {
        parse(
            format!(
                r#"{{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{input}}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    fn file_with(lines: usize) -> (tempdir::Dir, String) {
        let dir = tempdir::Dir::new();
        let path = dir.0.join("f.txt");
        std::fs::write(&path, "x\n".repeat(lines)).unwrap();
        let p = path.display().to_string();
        (dir, p)
    }

    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Self {
                use std::sync::atomic::{AtomicU32, Ordering};
                static N: AtomicU32 = AtomicU32::new(0);
                let p = std::env::temp_dir().join(format!(
                    "ak-hook-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&p).unwrap();
                Self(p)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn effective_lines_decide() {
        let (_d, f) = file_with(2000);
        let big = |input: &str| decide(&payload(&input.replace("F", &f)), 400);
        assert!(matches!(big(r#"{"file_path":"F"}"#), Decision::Deny(_)));
        assert!(matches!(
            big(r#"{"file_path":"F","offset":1,"limit":400}"#),
            Decision::Allow
        ));
        assert!(matches!(
            big(r#"{"file_path":"F","limit":"300"}"#),
            Decision::Allow
        ));
        assert!(matches!(
            big(r#"{"file_path":"F","offset":1700}"#),
            Decision::Allow
        ));
        assert!(matches!(
            big(r#"{"file_path":"F","offset":10}"#),
            Decision::Deny(_)
        ));
        assert!(matches!(
            big(r#"{"file_path":"F","limit":2000}"#),
            Decision::Deny(_)
        ));
        assert!(matches!(
            big(r#"{"file_path":"F","limit":null}"#),
            Decision::Deny(_)
        ));
        let (_d2, small) = file_with(100);
        assert!(matches!(
            decide(&payload(&format!(r#"{{"file_path":"{small}"}}"#)), 400),
            Decision::Allow
        ));
    }

    #[test]
    fn the_scanner_finds_the_end_of_the_object_across_chunks() {
        let text = br#"{"a":"}\"{","b":[1,{"c":2}]} basura"#;
        let mut s = Scanner::default();
        assert_eq!(s.feed(&text[..10]), None);
        let end = s.feed(&text[10..]).unwrap();
        assert_eq!(&text[..10 + end], br#"{"a":"}\"{","b":[1,{"c":2}]}"#);
    }

    #[test]
    fn the_parser_rejects_garbage_and_decodes_escapes() {
        assert!(parse(b"{\"a\":1,}").is_err());
        assert!(parse(b"{\"a\":1} x").is_err());
        assert!(parse(&[b'['; 100]).is_err());
        let v = parse(b"{\"p\":\"a\\u00e9\\ud83d\\ude00\\n\"}").unwrap();
        assert_eq!(
            v.get("p").and_then(Json::as_str),
            Some("a\u{e9}\u{1F600}\n")
        );
    }
}
