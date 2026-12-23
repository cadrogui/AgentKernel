//! Lexer de shell para el clasificador de riesgo y las guardas, sin ejecutar nada.
//!
//! Lee el texto como `bash` (en una pasada sobre `&str`/bytes, sin armar `Vec<char>`):
//! - comillas simples `'…'`, dobles `"…"` (desviación deliberada D3: `\` se quita ante
//!   cualquier carácter, igual que en `main`, más continuación de línea `\<LF>`), ANSI-C
//!   `$'…'` (con corte en `\0` y reemplazo de Unicode inválido) y `$"…"`;
//! - continuación de línea `\<LF>` fuera de comillas simples/`$'…'`, incluso en medio de
//!   operadores y redirecciones;
//! - separadores de palabras estrictos: solo espacio y tabulador (`\r`, `\v`, `\f` y espacios
//!   Unicode quedan dentro de la palabra);
//! - comentarios `#` solo al inicio de una palabra nueva (nunca en comillas, `${…}`, `$((…))`,
//!   `((…))` ni patrones extendidos `@(`/`*(`/…), descartando su texto pero extrayendo `$(…)` y
//!   `` `…` `` de adentro;
//! - operadores de control (`;`, `&`, `&&`, `||`, `|`, `|&`, `\n`, `(`, `)`, `;;`, `;&`, `;;&`)
//!   y redirecciones (`<`, `>`, `>>`, `>|`, `<>`, `&>`, `&>>`, `<&`, `>&`, `<<`, `<<-`, `<<<`)
//!   con descriptor numérico o `{nombre}` pegado, separadas de `argv`;
//! - contextos `((…))`, `$((…))` y `[[ … ]]` donde `<`, `>` y `<<` no son redirecciones;
//! - sustituciones `$(…)`, `` `…` `` (con desescapado), `<(…)` y `>(…)` buscando el cierre con
//!   el mismo lexer;
//! - here-docs `<<` y `<<-` consumidos tras el fin de la línea lógica, cuyo cuerpo se analiza
//!   aparte (y con delimitador sin comillas se extraen además sus `$(…)` y `` `…` ``);
//! - tope compartido de profundidad `MAX_DEPTH = 32` y presupuesto propio de bytes que cortan en el
//!   acto y marcan `truncated = true` para que los tres motores fallen cerrado;
//! - modo heredado [`LexMode::Legacy`] (`parse_with_mode`), que conserva el algoritmo exacto de
//!   `main` (`3dac712`, sobre `&str`/bytes, con `redirects` vacío, `MAX_DEPTH = 32` y presupuesto
//!   propio) como red de seguridad con veto en los tres motores, más el atajo demostrado
//!   [`is_legacy_equivalent`] (ASCII sin metacaracteres, comillas ni `for`/`select`) para omitir
//!   las lecturas adicionales cuando ambos lexers son idénticos;
//! - propagación de entrada literal por tubería ([`with_piped_stdin`], [`parse_for_eval`],
//!   T-22c-2b-1): en la tercera lectura (`LexMode::New` con `piped_stdin = true`), los productores
//!   literales (`echo`, `printf`, `cat` sin operandos de archivo con here-string/here-doc propio)
//!   agregan here-strings sintéticos (`Redirect.synthetic = true`) a los comandos aguas abajo
//!   (atravesando filtros y sin cortar entre hermanos de un grupo), con tope `4 * input_bytes +
//!   4096` que marca `truncated = true` para fallar cerrado; [`has_piped_producer`] detecta en la
//!   lectura `New` si algún nivel tuvo productor literal en tubería.

use std::collections::{HashMap, HashSet};

/// Tope compartido de profundidad para toda anidación del lexer (D11).
pub(crate) const MAX_DEPTH: usize = 32;

/// Piso mínimo del presupuesto de trabajo del lexer en bytes leídos (64 KiB).
pub(crate) const LEXER_BUDGET_MIN: usize = 64 * 1024;

/// Multiplicador proporcional al largo de la entrada para el presupuesto de trabajo del lexer.
/// Con 64×, cualquier entrada lineal (incluidos here-docs anidados hasta el tope de profundidad
/// y las dos lecturas de cuerpos con `#`) queda muy por debajo del tope, mientras que cualquier
/// explosión superlineal (p. ej. retrocesos exponenciales de `$((`) se corta en milisegundos y
/// falla cerrado marcando `truncated = true`.
pub(crate) const LEXER_BUDGET_MULTIPLIER: usize = 64;

/// Centinela agregado por [`simple_commands`] cuando `parse` alcanza [`MAX_DEPTH`] o agota su
/// presupuesto de trabajo, para que cualquier llamador de la interfaz heredada falle cerrado en
/// los tres motores (D11).
pub(crate) const TRUNCATED_SENTINEL: &str = "__ak_shell_truncated__";

/// Resultado de analizar un comando de shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub(crate) commands: Vec<SimpleCommand>,
    pub(crate) truncated: bool,
    /// Verdadero si apareció una construcción ambigua entre shells reales (p. ej. `'` o `$'`
    /// dentro de `"${…}"`) y `commands` contiene la unión de las dos lecturas.
    pub(crate) ambiguous: bool,
}

/// Un comando simple: su `argv` sin redirecciones, sus redirecciones aparte y el operador con
/// que termina.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SimpleCommand {
    pub(crate) words: Vec<String>,
    pub(crate) redirects: Vec<Redirect>,
    pub(crate) terminator: Terminator,
    /// Verdadero si este comando alimenta una tubería hacia el comando siguiente (ya sea por su
    /// propio terminador `|`/`|&` o porque pertenece a un grupo `(…)` o `{ …; }` seguido de `|`).
    pub(crate) piped_to_next: bool,
}

impl SimpleCommand {
    /// Verdadero si el comando recibe algún here-doc (`<<` o `<<-`).
    pub(crate) fn has_heredoc(&self) -> bool {
        self.redirects
            .iter()
            .any(|r| matches!(r.op, RedirectOp::HereDoc | RedirectOp::HereDocStrip))
    }

    /// Palabras normalizadas para la interfaz heredada cuando el comando es solo redirecciones
    /// (p. ej. `> prod.db` → `[">", "prod.db"]`).
    fn normalized_redirect_words(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.redirects.len() * 2);
        for r in &self.redirects {
            match &r.fd {
                Some(fd) => out.push(format!("{fd}{}", r.op.as_str())),
                None => out.push(r.op.as_str().to_owned()),
            }
            if !r.target.is_empty() {
                out.push(r.target.clone());
            }
        }
        out
    }
}

/// Redirección asociada a un [`SimpleCommand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Redirect {
    /// Descriptor pegado delante (`"2"`, `"10"`, `"{fd}"`), si lo hay.
    pub(crate) fd: Option<String>,
    pub(crate) op: RedirectOp,
    /// Palabra destino (o delimitador en un here-doc, o descriptor destino en `>&`/`<&`).
    pub(crate) target: String,
    /// Cuerpo de un here-doc (`<<` / `<<-`).
    pub(crate) heredoc: Option<HereDoc>,
    /// Verdadero si esta redirección fue sintetizada por [`with_piped_stdin`] a partir de un
    /// productor literal aguas arriba en una tubería (`false` en todo lo que arma el lexer).
    pub(crate) synthetic: bool,
}

impl Redirect {
    /// Verdadero si es una duplicación o cierre de descriptor (`>&1`, `>&-`, `<&3-`), sin destino
    /// de archivo (D8).
    pub(crate) fn is_fd_dup(&self) -> bool {
        matches!(self.op, RedirectOp::DupIn | RedirectOp::DupOut) && is_fd_dup_target(&self.target)
    }
}

/// Cuerpo de un here-doc ya consumido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HereDoc {
    pub(crate) body: String,
    pub(crate) quoted: bool,
}

/// Operador de redirección.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectOp {
    In,
    Out,
    Append,
    Clobber,
    InOut,
    AndOut,
    AndAppend,
    DupIn,
    DupOut,
    HereDoc,
    HereDocStrip,
    HereString,
}

impl RedirectOp {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::In => "<",
            Self::Out => ">",
            Self::Append => ">>",
            Self::Clobber => ">|",
            Self::InOut => "<>",
            Self::AndOut => "&>",
            Self::AndAppend => "&>>",
            Self::DupIn => "<&",
            Self::DupOut => ">&",
            Self::HereDoc => "<<",
            Self::HereDocStrip => "<<-",
            Self::HereString => "<<<",
        }
    }
}

/// Operador de control con que termina un [`SimpleCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminator {
    End,
    Newline,
    Semi,
    Amp,
    And,
    Or,
    Pipe,
    PipeAnd,
    LParen,
    RParen,
    DoubleSemi,
    SemiAmp,
    DoubleSemiAmp,
}

/// Modo del lexer de shell: `New` (fiel a bash, por defecto) o `Legacy` (algoritmo de `main`
/// `3dac712` con tope de profundidad y presupuesto, usado como red de seguridad con veto).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum LexMode {
    #[default]
    New,
    Legacy,
}

/// Verdadero si `src` produce el mismo árbol de comandos en `New` y `Legacy` y en los tres
/// motores, por lo que la segunda lectura con veto puede omitirse.
///
/// Condición suficiente: ASCII puro, sin `<`, `>`, `#`, `$`, `` ` ``, `\`, `(`, `)`, `|`, `'`,
/// `"`, `\r`, `\x0b` (`\v`) ni `\x0c` (`\f`), y sin las subcadenas `for` ni `select`. Las comillas
/// se excluyen porque ambos lexers las quitan antes de reconocer palabras clave (`f""or`, `f''or`,
/// `s""elect`).
pub(crate) fn is_legacy_equivalent(src: &str) -> bool {
    if !src.is_ascii() {
        return false;
    }
    if src.bytes().any(|b| {
        matches!(
            b,
            b'<' | b'>'
                | b'#'
                | b'$'
                | b'`'
                | b'\\'
                | b'('
                | b')'
                | b'|'
                | b'\''
                | b'"'
                | b'\r'
                | 0x0b
                | 0x0c
        )
    }) {
        return false;
    }
    !src.contains("for") && !src.contains("select")
}

/// Analiza `src` en comandos simples con redirecciones separadas y terminador (D1), usando el
/// lexer nuevo ([`LexMode::New`]).
///
/// Cuando dentro de un `"${…}"` aparece una comilla simple `'` (o `$'`), `bash` y `zsh` discrepan
/// sobre si abre comilla simple o es literal: en ese caso se entregan los comandos de **las dos**
/// lecturas (como mucho dos pasadas sobre `src`, compartiendo el mismo presupuesto).
pub(crate) fn parse(src: &str) -> Parsed {
    parse_with_mode(src, LexMode::New)
}

/// Analiza `src` en el modo indicado ([`LexMode::New`] o [`LexMode::Legacy`]).
pub(crate) fn parse_with_mode(src: &str, mode: LexMode) -> Parsed {
    match mode {
        LexMode::New => parse_new(src),
        LexMode::Legacy => parse_legacy(src),
    }
}

/// Helper único para los puntos de evaluación de comandos de los tres motores (T-22c-2b-1 D1):
/// analiza `src` con [`parse_with_mode`] y, si `piped_stdin` está activo en [`LexMode::New`],
/// propaga las entradas literales por tubería con [`with_piped_stdin`] antes de evaluar (y antes
/// de anexar redirecciones heredadas). Si se supera el tope de bytes sintéticos, marca
/// `truncated = true` para fallar cerrado.
pub(crate) fn parse_for_eval(src: &str, mode: LexMode, piped_stdin: bool) -> Parsed {
    let mut parsed = parse_with_mode(src, mode);
    if parsed.truncated || !piped_stdin || mode != LexMode::New {
        return parsed;
    }
    if with_piped_stdin_in_place(&mut parsed.commands, src.len()) {
        parsed.truncated = true;
    }
    parsed
}

/// Verdadero si algún comando de `commands` alimenta una tubería (`piped_to_next`) y es un
/// productor literal (`echo`, `printf` o `cat` con here-string/here-doc propio).
///
/// Sin asignaciones: si es falso en toda la lectura `New`, `with_piped_stdin` no agregaría ninguna
/// redirección sintética en ningún nivel y la lectura 3 sería idéntica a la lectura 1.
pub(crate) fn has_piped_producer(commands: &[SimpleCommand]) -> bool {
    commands
        .iter()
        .any(|cmd| cmd.piped_to_next && is_literal_producer(cmd))
}

fn is_shell_var_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Devuelve `(nombre_base, args)` del comando tras saltear palabras clave del shell, asignaciones
/// iniciales (`NOMBRE=valor`) y los prefijos `time [-p]`, `command [-p]` y `builtin`.
fn producer_command(cmd: &SimpleCommand) -> Option<(&str, &[String])> {
    let mut i = 0;
    while let Some(w) = cmd.words.get(i) {
        let s = w.as_str();
        if matches!(
            s,
            "{" | "(" | "!" | "then" | "do" | "else" | "elif" | "builtin"
        ) || is_shell_var_assignment(s)
        {
            i += 1;
        } else if matches!(s, "time" | "command") {
            i += 1;
            if cmd.words.get(i).map(String::as_str) == Some("-p") {
                i += 1;
            }
        } else {
            break;
        }
    }
    let first = cmd.words.get(i)?;
    let base = first.rsplit('/').next().unwrap_or(first);
    Some((base, &cmd.words[i + 1..]))
}

/// Reemplaza en el formato de `printf` únicamente las secuencias `\n`, `\t` y `\r` por un espacio.
fn replace_printf_ws_escapes(fmt: &str) -> String {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' && matches!(chars.as_str().as_bytes().first(), Some(b'n' | b't' | b'r')) {
            let _ = chars.next();
            out.push(' ');
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_literal_producer(cmd: &SimpleCommand) -> bool {
    let Some((base, args)) = producer_command(cmd) else {
        return false;
    };
    match base {
        "echo" | "printf" => true,
        "cat" => {
            let mut after_ddash = false;
            let has_file_operand = args.iter().any(|a| {
                if !after_ddash && a == "--" {
                    after_ddash = true;
                    return false;
                }
                if after_ddash {
                    a != "-"
                } else {
                    !a.starts_with('-')
                }
            });
            !has_file_operand
                && cmd.redirects.iter().any(|r| {
                    (r.op == RedirectOp::HereString && !r.synthetic) || r.heredoc.is_some()
                })
        }
        _ => false,
    }
}

/// Extrae los textos literales que produce `cmd` por stdout si es un productor literal (`echo`,
/// `printf` o `cat` sin operandos de archivo con here-string/here-doc propio).
///
/// Devuelve `None` si `cmd` no es un productor literal (atraviesa la tubería); devuelve
/// `Some(texts)` si sí lo es (aunque `texts` esté vacío, p. ej. `echo` sin argumentos, para que
/// corte la propagación de tuberías previas).
fn literal_producer_texts(cmd: &SimpleCommand) -> Option<Vec<String>> {
    let (base, args) = producer_command(cmd)?;
    match base {
        "echo" => {
            let mut start = 0;
            while let Some(a) = args.get(start) {
                if a.starts_with('-')
                    && a.len() > 1
                    && a[1..].bytes().all(|b| matches!(b, b'n' | b'e' | b'E'))
                {
                    start += 1;
                } else {
                    break;
                }
            }
            let joined = args[start..].join(" ");
            if joined.is_empty() {
                Some(Vec::new())
            } else {
                Some(vec![joined])
            }
        }
        "printf" => {
            let args = if args.first().map(String::as_str) == Some("--") {
                &args[1..]
            } else {
                args
            };
            if args.is_empty() {
                return Some(Vec::new());
            }
            let fmt = replace_printf_ws_escapes(&args[0]);
            let mut out = Vec::with_capacity(2);
            let all = if args.len() == 1 {
                fmt
            } else {
                let mut s = fmt;
                for a in &args[1..] {
                    s.push(' ');
                    s.push_str(a);
                }
                s
            };
            if !all.is_empty() {
                out.push(all);
            }
            if args.len() > 1 {
                let after_fmt = args[1..].join(" ");
                if !after_fmt.is_empty() && out.first().map(String::as_str) != Some(&after_fmt) {
                    out.push(after_fmt);
                }
            }
            Some(out)
        }
        "cat" => {
            let mut after_ddash = false;
            let has_file_operand = args.iter().any(|a| {
                if !after_ddash && a == "--" {
                    after_ddash = true;
                    return false;
                }
                if after_ddash {
                    a != "-"
                } else {
                    !a.starts_with('-')
                }
            });
            if has_file_operand {
                return None;
            }
            let mut has_inline_input = false;
            let mut out = Vec::new();
            for r in &cmd.redirects {
                if r.op == RedirectOp::HereString && !r.synthetic {
                    has_inline_input = true;
                    if !r.target.is_empty() {
                        out.push(r.target.clone());
                    }
                }
                if let Some(hd) = &r.heredoc {
                    has_inline_input = true;
                    if !hd.body.is_empty() {
                        out.push(hd.body.clone());
                    }
                }
            }
            if has_inline_input { Some(out) } else { None }
        }
        _ => None,
    }
}

/// Costo mínimo por redirección sintética para acotar la cantidad total de elementos bajo el tope
/// en bytes (`echo a | x | x ...` con textos de 1 byte).
const MIN_SYNTHETIC_REDIRECT_COST: usize = 16;

/// Agrega here-strings sintéticos (`Redirect.synthetic = true`) a cada comando que recibe entrada
/// por tubería desde productores literales (`echo`, `printf`, `cat` con here-string/here-doc),
/// atravesando filtros intermedios (`tee`, `sed`, `cat archivo`) y cortando en productores cuyo
/// terminador es `|` o `|&` (sin cortar entre hermanos de un grupo `{ …; } |` o `( … ) |`).
///
/// Devuelve `(comandos, true)` si la suma de costos sintéticos (`max(largo, 16)` por redirección)
/// supera `4 * input_bytes + 4096`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn with_piped_stdin(
    commands: &[SimpleCommand],
    input_bytes: usize,
) -> (Vec<SimpleCommand>, bool) {
    let mut out = commands.to_vec();
    let overflow = with_piped_stdin_in_place(&mut out, input_bytes);
    (out, overflow)
}

fn with_piped_stdin_in_place(commands: &mut [SimpleCommand], input_bytes: usize) -> bool {
    let cap = input_bytes.saturating_mul(4).saturating_add(4096);
    let mut flowing: Vec<String> = Vec::new();
    let mut flowing_set: HashSet<String> = HashSet::new();
    let mut total_synthetic_bytes: usize = 0;

    for cmd in commands.iter_mut() {
        let prod_texts = if cmd.piped_to_next {
            literal_producer_texts(cmd)
        } else {
            None
        };
        if !flowing.is_empty() {
            let orig_len = cmd.redirects.len();
            let orig_here_count = cmd.redirects[..orig_len]
                .iter()
                .filter(|r| r.op == RedirectOp::HereString)
                .count();
            let orig_here_set: Option<HashSet<String>> = if orig_here_count > 4 {
                Some(
                    cmd.redirects[..orig_len]
                        .iter()
                        .filter(|r| r.op == RedirectOp::HereString)
                        .map(|r| r.target.clone())
                        .collect(),
                )
            } else {
                None
            };
            for text in &flowing {
                let already_present = if orig_here_count == 0 {
                    false
                } else if let Some(set) = &orig_here_set {
                    set.contains(text.as_str())
                } else {
                    cmd.redirects[..orig_len]
                        .iter()
                        .any(|r| r.op == RedirectOp::HereString && r.target == *text)
                };
                if already_present {
                    continue;
                }
                total_synthetic_bytes = total_synthetic_bytes
                    .saturating_add(text.len().max(MIN_SYNTHETIC_REDIRECT_COST));
                if total_synthetic_bytes > cap {
                    return true;
                }
                cmd.redirects.push(Redirect {
                    fd: None,
                    op: RedirectOp::HereString,
                    target: text.clone(),
                    heredoc: None,
                    synthetic: true,
                });
            }
        }

        if !cmd.piped_to_next {
            flowing.clear();
            flowing_set.clear();
        } else if let Some(prod_texts) = prod_texts {
            if matches!(cmd.terminator, Terminator::Pipe | Terminator::PipeAnd) {
                flowing.clear();
                flowing_set.clear();
            }
            for text in prod_texts {
                if flowing_set.insert(text.clone()) {
                    flowing.push(text);
                }
            }
        }
    }

    false
}

fn parse_new(src: &str) -> Parsed {
    let mut commands = Vec::new();
    let mut truncated = false;
    let mut ambiguous = false;
    let mut budget = src
        .len()
        .saturating_mul(LEXER_BUDGET_MULTIPLIER)
        .max(LEXER_BUDGET_MIN);
    {
        let mut lex = Lexer::new(
            src,
            0,
            true,
            false,
            &mut truncated,
            &mut ambiguous,
            &mut budget,
            None,
        );
        lex.parse_scope(false, &mut commands);
    }
    if ambiguous && !truncated {
        let mut lex2 = Lexer::new(
            src,
            0,
            true,
            true,
            &mut truncated,
            &mut ambiguous,
            &mut budget,
            None,
        );
        lex2.parse_scope(false, &mut commands);
    }
    Parsed {
        commands,
        truncated,
        ambiguous,
    }
}

/// Lexer heredado (`main` `3dac712`), sobre `&str`/bytes con tope de profundidad [`MAX_DEPTH`] y
/// presupuesto propio de bytes leídos. Devuelve comandos con `redirects` vacío.
fn parse_legacy(src: &str) -> Parsed {
    let mut commands = Vec::new();
    let mut truncated = false;
    let mut budget = src
        .len()
        .saturating_mul(LEXER_BUDGET_MULTIPLIER)
        .max(LEXER_BUDGET_MIN);
    legacy_split_into(src, 0, &mut commands, &mut budget, &mut truncated);
    Parsed {
        commands,
        truncated,
        ambiguous: false,
    }
}

fn legacy_charge(budget: &mut usize, truncated: &mut bool, units: usize) -> bool {
    if *truncated {
        return false;
    }
    let cost = units.max(1);
    if cost > *budget {
        *budget = 0;
        *truncated = true;
        false
    } else {
        *budget -= cost;
        true
    }
}

fn legacy_split_into(
    src: &str,
    depth: usize,
    out: &mut Vec<SimpleCommand>,
    budget: &mut usize,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }
    if depth > MAX_DEPTH {
        *truncated = true;
        return;
    }
    let bytes = src.as_bytes();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut i = 0;
    let flush = |word: &mut String, in_word: &mut bool, words: &mut Vec<String>| {
        if *in_word {
            words.push(std::mem::take(word));
            *in_word = false;
        }
    };
    while !*truncated && i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                in_word = true;
                i += 1;
                let seg_start = i;
                let tail = &bytes[i..];
                if let Some(p) = tail.iter().position(|&b| b == b'\'') {
                    if !legacy_charge(budget, truncated, p + 2) {
                        return;
                    }
                    word.push_str(&src[seg_start..seg_start + p]);
                    i = seg_start + p + 1;
                } else {
                    if !legacy_charge(budget, truncated, tail.len() + 1) {
                        return;
                    }
                    word.push_str(&src[seg_start..]);
                    i = bytes.len();
                }
            }
            b'"' => {
                in_word = true;
                i += 1;
                if !legacy_charge(budget, truncated, 1) {
                    return;
                }
                while !*truncated && i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = src[i..].chars().next().unwrap();
                        if !legacy_charge(budget, truncated, 1 + ch.len_utf8()) {
                            return;
                        }
                        word.push(ch);
                        i += ch.len_utf8();
                    } else if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
                        if !legacy_charge(budget, truncated, 2) {
                            return;
                        }
                        let (inner, end) = legacy_balanced(src, i + 2, budget, truncated);
                        legacy_split_into(inner, depth + 1, out, budget, truncated);
                        word.push_str("$(...)");
                        i = end;
                    } else if bytes[i] == b'`' {
                        if !legacy_charge(budget, truncated, 1) {
                            return;
                        }
                        let (inner, end) = legacy_until_backtick(src, i + 1, budget, truncated);
                        legacy_split_into(inner, depth + 1, out, budget, truncated);
                        word.push_str("$(...)");
                        i = end;
                    } else {
                        let run_start = i;
                        i += 1;
                        while i < bytes.len()
                            && !matches!(bytes[i], b'"' | b'\\' | b'`')
                            && !(bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'('))
                        {
                            i += 1;
                        }
                        if !legacy_charge(budget, truncated, i - run_start) {
                            return;
                        }
                        word.push_str(&src[run_start..i]);
                    }
                }
                if !*truncated && i < bytes.len() && bytes[i] == b'"' {
                    if !legacy_charge(budget, truncated, 1) {
                        return;
                    }
                    i += 1;
                }
            }
            b'\\' => {
                in_word = true;
                i += 1;
                if i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap();
                    if !legacy_charge(budget, truncated, 1 + ch.len_utf8()) {
                        return;
                    }
                    word.push(ch);
                    i += ch.len_utf8();
                } else if !legacy_charge(budget, truncated, 1) {
                    return;
                }
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                if !legacy_charge(budget, truncated, 2) {
                    return;
                }
                let (inner, end) = legacy_balanced(src, i + 2, budget, truncated);
                legacy_split_into(inner, depth + 1, out, budget, truncated);
                in_word = true;
                word.push_str("$(...)");
                i = end;
            }
            b'`' => {
                if !legacy_charge(budget, truncated, 1) {
                    return;
                }
                let (inner, end) = legacy_until_backtick(src, i + 1, budget, truncated);
                legacy_split_into(inner, depth + 1, out, budget, truncated);
                in_word = true;
                word.push_str("$(...)");
                i = end;
            }
            b';' | b'|' | b'&' | b'\n' | b'(' | b')' => {
                if !legacy_charge(budget, truncated, 1) {
                    return;
                }
                flush(&mut word, &mut in_word, &mut words);
                if !words.is_empty() {
                    out.push(SimpleCommand {
                        words: std::mem::take(&mut words),
                        redirects: Vec::new(),
                        terminator: Terminator::End,
                        piped_to_next: false,
                    });
                }
                i += 1;
            }
            b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {
                if !legacy_charge(budget, truncated, 1) {
                    return;
                }
                flush(&mut word, &mut in_word, &mut words);
                i += 1;
            }
            b if b.is_ascii() => {
                let run_start = i;
                i += 1;
                while i < bytes.len()
                    && bytes[i].is_ascii()
                    && !matches!(
                        bytes[i],
                        b'\''
                            | b'"'
                            | b'\\'
                            | b'`'
                            | b';'
                            | b'|'
                            | b'&'
                            | b'\n'
                            | b'('
                            | b')'
                            | b' '
                            | b'\t'
                            | b'\r'
                            | 0x0b
                            | 0x0c
                    )
                    && !(bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'('))
                {
                    i += 1;
                }
                if !legacy_charge(budget, truncated, i - run_start) {
                    return;
                }
                in_word = true;
                word.push_str(&src[run_start..i]);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                if !legacy_charge(budget, truncated, ch.len_utf8()) {
                    return;
                }
                if ch.is_whitespace() {
                    flush(&mut word, &mut in_word, &mut words);
                } else {
                    in_word = true;
                    word.push(ch);
                }
                i += ch.len_utf8();
            }
        }
    }
    if *truncated {
        return;
    }
    flush(&mut word, &mut in_word, &mut words);
    if !words.is_empty() {
        out.push(SimpleCommand {
            words,
            redirects: Vec::new(),
            terminator: Terminator::End,
            piped_to_next: false,
        });
    }
}

/// Contenido de `$(` … `)` desde `start` (ya pasado el paréntesis) y el índice siguiente en modo
/// heredado, acotado por `budget`.
fn legacy_balanced<'a>(
    src: &'a str,
    start: usize,
    budget: &mut usize,
    truncated: &mut bool,
) -> (&'a str, usize) {
    let bytes = src.as_bytes();
    let limit = bytes.len().min(start.saturating_add(*budget));
    let mut depth = 1usize;
    let mut i = start;
    while i < limit {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    *budget = budget.saturating_sub(i - start + 1);
                    return (&src[start..i], i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    *budget = budget.saturating_sub(i - start);
    if i < bytes.len() {
        *truncated = true;
        return ("", bytes.len());
    }
    (&src[start..], bytes.len())
}

fn legacy_until_backtick<'a>(
    src: &'a str,
    start: usize,
    budget: &mut usize,
    truncated: &mut bool,
) -> (&'a str, usize) {
    let bytes = src.as_bytes();
    let tail = &bytes[start..];
    let found = tail.iter().position(|&b| b == b'`');
    let scanned = found.map_or(tail.len(), |p| p + 1);
    if scanned > *budget {
        *budget = 0;
        *truncated = true;
        return ("", bytes.len());
    }
    *budget -= scanned;
    match found {
        Some(p) => (&src[start..start + p], start + p + 1),
        None => (&src[start..], bytes.len()),
    }
}

/// Comandos simples de `src`, cada uno como lista de palabras (`argv` sin redirecciones).
///
/// Un comando que solo contiene redirecciones (`> prod.db`) se devuelve normalizado para que
/// siga clasificando como R2 `unknown`; si se alcanza [`MAX_DEPTH`], se agrega
/// [`TRUNCATED_SENTINEL`] para fallar cerrado (D1, D11).
pub fn simple_commands(src: &str) -> Vec<Vec<String>> {
    let parsed = parse(src);
    let mut out = Vec::with_capacity(parsed.commands.len() + usize::from(parsed.truncated));
    for cmd in parsed.commands {
        if !cmd.words.is_empty() {
            out.push(cmd.words);
        } else if !cmd.redirects.is_empty() {
            let norm = cmd.normalized_redirect_words();
            if !norm.is_empty() {
                out.push(norm);
            }
        }
    }
    if parsed.truncated {
        out.push(vec![TRUNCATED_SENTINEL.to_owned()]);
    }
    out
}

struct PendingHereDoc {
    cmd_idx: Option<usize>,
    redir_idx: usize,
    delim: String,
    strip_tabs: bool,
    quoted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenGroup {
    /// Subshell `(`, arreglo `a=(…)` o patrón extendido `@(…)`.
    Subshell { start_idx: usize },
    /// Comando compuesto `case <word> in ... esac`.
    Case(CaseState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaseState {
    /// Tras `case`: esperando la palabra sujeto.
    ExpectWord,
    /// Tras `case <word>`: esperando `in`.
    ExpectIn,
    /// Justo después de `in` o de `;;`, `;&`, `;;&`: un `esac` sin comillas cierra el `case`;
    /// un `(` o cualquier otra palabra inician un patrón.
    ExpectPatternStart,
    /// Dentro de un patrón (tras `(` o la primera palabra del patrón), hasta su `)`.
    InPattern,
    /// Dentro del cuerpo de una rama del `case`, hasta `;;`, `;&`, `;;&` o `esac`.
    InBody,
}

/// Clave de deduplicación de sustituciones ya analizadas en el nivel raíz de un cuerpo de
/// here-doc (L-1048): lleva la posición y el contexto de comillas dobles del que depende cómo se
/// leen `` `…` `` y `$((…))`. (`comments_enabled` no entra porque `read_cmd_sub` y `read_backticks`
/// siempre fuerzan `comments_enabled = true`, y `try_read_arith_expansion` no lo usa.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SeenSubKey {
    start: usize,
    in_double_quotes: bool,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    comments_enabled: bool,
    /// Cuando es verdadero, dentro de `"${…}"` una `'` abre comilla simple y `$'` abre comilla
    /// ANSI-C (lectura de `bash` 3.2 y de `bash` 5 en operadores de patrón `#`/`%`/`/`).
    single_quote_in_dq_param: bool,
    truncated: &'a mut bool,
    ambiguous: &'a mut bool,
    budget: &'a mut usize,
    /// Sustituciones ya analizadas en el nivel raíz de este `Lexer` (mapa `(inicio, in_dq) -> fin`),
    /// para entregar cada sustitución de un cuerpo de here-doc una sola vez por contexto aunque la
    /// encuentren varias lecturas (con `#`, sin `#` y cruda).
    seen_subs: Option<&'a mut HashMap<SeenSubKey, usize>>,
    seen_subs_depth: usize,
    /// Posiciones `(sub_start, in_double_quotes)` donde ya falló la lectura aritmética tentativa
    /// de `$((`, para no reintentarla y evitar retrocesos repetidos.
    failed_arith: HashSet<(usize, bool)>,
}

impl<'a> Lexer<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        src: &'a str,
        depth: usize,
        comments_enabled: bool,
        single_quote_in_dq_param: bool,
        truncated: &'a mut bool,
        ambiguous: &'a mut bool,
        budget: &'a mut usize,
        seen_subs: Option<&'a mut HashMap<SeenSubKey, usize>>,
    ) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth,
            comments_enabled,
            single_quote_in_dq_param,
            truncated,
            ambiguous,
            budget,
            seen_subs,
            seen_subs_depth: depth,
            failed_arith: HashSet::new(),
        }
    }

    #[inline]
    fn charge(&mut self, bytes: usize) -> bool {
        if bytes > *self.budget {
            *self.budget = 0;
            *self.truncated = true;
            false
        } else {
            *self.budget -= bytes;
            true
        }
    }

    #[inline]
    fn skip_continuations_at(&self, mut p: usize) -> usize {
        while p + 1 < self.bytes.len() && self.bytes[p] == b'\\' && self.bytes[p + 1] == b'\n' {
            p += 2;
        }
        p
    }

    #[inline]
    fn skip_continuations(&mut self) {
        let next = self.skip_continuations_at(self.pos);
        if next > self.pos {
            let skipped = next - self.pos;
            self.pos = next;
            let _ = self.charge(skipped);
        }
    }

    fn current_char(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.current_char()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn enter_nested(&mut self, next_depth: usize) -> bool {
        if next_depth > MAX_DEPTH {
            *self.truncated = true;
            false
        } else {
            true
        }
    }

    /// Comprueba si una sustitución que empieza en `start` con el mismo `in_double_quotes` ya fue
    /// analizada en este nivel raíz.
    fn lookup_seen_sub(&self, start: usize, in_double_quotes: bool) -> Option<usize> {
        if self.depth == self.seen_subs_depth
            && let Some(map) = self.seen_subs.as_deref()
        {
            return map
                .get(&SeenSubKey {
                    start,
                    in_double_quotes,
                })
                .copied();
        }
        None
    }

    /// Registra una sustitución `[start..end)` ya analizada en este nivel raíz con su contexto de
    /// comillas dobles.
    fn record_seen_sub(&mut self, start: usize, in_double_quotes: bool, end: usize) {
        if !*self.truncated
            && self.depth == self.seen_subs_depth
            && let Some(map) = self.seen_subs.as_deref_mut()
        {
            map.insert(
                SeenSubKey {
                    start,
                    in_double_quotes,
                },
                end,
            );
        }
    }

    /// Analiza un ámbito (el texto entero o el interior de `$(…)`, `<(…)`, `>(…)`).
    /// Devuelve `true` si cerró con `)` cuando `stop_on_rparen` está activo.
    fn parse_scope(&mut self, stop_on_rparen: bool, out: &mut Vec<SimpleCommand>) -> bool {
        if *self.truncated {
            return false;
        }
        let mut scope_cmds: Vec<SimpleCommand> = Vec::new();
        let mut deferred_cmds: Vec<SimpleCommand> = Vec::new();
        let mut words: Vec<String> = Vec::new();
        let mut words_quoted: Vec<bool> = Vec::new();
        let mut redirects: Vec<Redirect> = Vec::new();
        let mut pending_heredocs: Vec<PendingHereDoc> = Vec::new();
        let mut pending_heredoc_assigned: usize = 0;
        let mut word = String::new();
        let mut in_word = false;
        let mut word_quoted = false;
        let mut in_double_bracket = false;
        let mut extglob_depth: usize = 0;
        let mut open_groups: Vec<OpenGroup> = Vec::new();
        let mut brace_starts: Vec<usize> = Vec::new();
        let mut last_closed_group: Option<usize> = None;
        let mut closed_rparen = false;

        let flush_word = |word: &mut String,
                          in_word: &mut bool,
                          word_quoted: &mut bool,
                          words: &mut Vec<String>,
                          words_quoted: &mut Vec<bool>,
                          redirects: &[Redirect],
                          scope_cmds_len: usize,
                          in_double_bracket: &mut bool,
                          open_groups: &mut Vec<OpenGroup>,
                          brace_starts: &mut Vec<usize>,
                          last_closed_group: &mut Option<usize>| {
            if *in_word {
                let w = std::mem::take(word);
                let quoted = *word_quoted;
                *in_word = false;
                *word_quoted = false;
                let mut closed_brace = false;
                if let Some(OpenGroup::Case(state)) = open_groups.last_mut() {
                    match state {
                        CaseState::ExpectWord => {
                            *state = CaseState::ExpectIn;
                        }
                        CaseState::ExpectIn => {
                            if !quoted && w == "in" {
                                *state = CaseState::ExpectPatternStart;
                            }
                        }
                        CaseState::ExpectPatternStart => {
                            if !quoted && w == "esac" {
                                open_groups.pop();
                            } else {
                                *state = CaseState::InPattern;
                            }
                        }
                        CaseState::InPattern => {}
                        CaseState::InBody => {
                            if !quoted {
                                let at_cmd_pos = is_at_cmd_pos(words, words_quoted, redirects);
                                if w == "[[" && at_cmd_pos {
                                    *in_double_bracket = true;
                                } else if w == "]]" && *in_double_bracket {
                                    *in_double_bracket = false;
                                } else if w == "case" && at_cmd_pos {
                                    open_groups.push(OpenGroup::Case(CaseState::ExpectWord));
                                } else if w == "esac" && at_cmd_pos {
                                    open_groups.pop();
                                } else if w == "{" && at_cmd_pos {
                                    brace_starts.push(scope_cmds_len);
                                } else if w == "}"
                                    && at_cmd_pos
                                    && let Some(start_idx) = brace_starts.pop()
                                {
                                    *last_closed_group = Some(start_idx);
                                    closed_brace = true;
                                }
                            }
                        }
                    }
                } else if !quoted {
                    let at_cmd_pos = is_at_cmd_pos(words, words_quoted, redirects);
                    if w == "[[" && at_cmd_pos {
                        *in_double_bracket = true;
                    } else if w == "]]" && *in_double_bracket {
                        *in_double_bracket = false;
                    } else if w == "case" && at_cmd_pos {
                        open_groups.push(OpenGroup::Case(CaseState::ExpectWord));
                    } else if w == "{" && at_cmd_pos {
                        brace_starts.push(scope_cmds_len);
                    } else if w == "}"
                        && at_cmd_pos
                        && let Some(start_idx) = brace_starts.pop()
                    {
                        *last_closed_group = Some(start_idx);
                        closed_brace = true;
                    }
                }
                if !closed_brace {
                    *last_closed_group = None;
                }
                words.push(w);
                words_quoted.push(quoted);
            }
        };

        let flush_cmd = |term: Terminator,
                         words: &mut Vec<String>,
                         words_quoted: &mut Vec<bool>,
                         redirects: &mut Vec<Redirect>,
                         scope_cmds: &mut Vec<SimpleCommand>,
                         pending_heredocs: &mut Vec<PendingHereDoc>,
                         pending_heredoc_assigned: &mut usize,
                         last_closed_group: &mut Option<usize>| {
            let is_pipe = matches!(term, Terminator::Pipe | Terminator::PipeAnd);
            if !words.is_empty() || !redirects.is_empty() {
                let idx = scope_cmds.len();
                words_quoted.clear();
                scope_cmds.push(SimpleCommand {
                    words: std::mem::take(words),
                    redirects: std::mem::take(redirects),
                    terminator: term,
                    piped_to_next: is_pipe,
                });
                for ph in &mut pending_heredocs[*pending_heredoc_assigned..] {
                    ph.cmd_idx = Some(idx);
                }
                *pending_heredoc_assigned = pending_heredocs.len();
            }
            if is_pipe {
                if let Some(start_idx) = last_closed_group.take() {
                    for cmd in &mut scope_cmds[start_idx..] {
                        cmd.piped_to_next = true;
                    }
                }
            } else if term != Terminator::RParen {
                *last_closed_group = None;
            }
        };

        while !*self.truncated {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                break;
            }
            let b = self.bytes[self.pos];
            match b {
                // D5: separadores de palabras solo espacio y tabulador.
                b' ' | b'\t' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    self.pos += 1;
                }
                // Salto de línea: operador de control + consumo de here-docs pendientes.
                b'\n' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    flush_cmd(
                        Terminator::Newline,
                        &mut words,
                        &mut words_quoted,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                        &mut pending_heredoc_assigned,
                        &mut last_closed_group,
                    );
                    in_double_bracket = false;
                    extglob_depth = 0;
                    self.pos += 1;
                    if !pending_heredocs.is_empty() {
                        pending_heredoc_assigned = 0;
                        self.consume_heredocs(
                            &mut pending_heredocs,
                            &mut scope_cmds,
                            &mut deferred_cmds,
                        );
                    }
                }
                // D4: comentario `#` solo al inicio de una palabra nueva, fuera de extglob y
                // cuando los comentarios están activos (en cuerpos de here-doc se hace una segunda
                // lectura con `comments_enabled = false`).
                b'#' if self.comments_enabled && !in_word && extglob_depth == 0 => {
                    let start = self.pos + 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    let comment_end = self.pos;
                    if !self.charge(comment_end.saturating_sub(start)) {
                        break;
                    }
                    self.scan_raw_substitutions_range(start, comment_end, &mut deferred_cmds);
                }
                // Comillas simples `'...'`: todo literal, sin continuación de línea.
                b'\'' => {
                    in_word = true;
                    word_quoted = true;
                    self.read_single_quoted(&mut word);
                }
                // Comillas dobles `"..."` (D3).
                b'"' => {
                    in_word = true;
                    word_quoted = true;
                    self.read_double_quoted(&mut word, &mut deferred_cmds);
                }
                // Escape fuera de comillas (`\<LF>` ya fue consumido arriba).
                b'\\' => {
                    in_word = true;
                    word_quoted = true;
                    self.pos += 1;
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
                // `$`: `$'…'`, `$"…"`, `$((…))`, `$(…)`, `${…}` o literal.
                b'$' => {
                    in_word = true;
                    self.read_dollar(false, &mut word, &mut word_quoted, &mut deferred_cmds);
                }
                // Comillas invertidas `` `…` `` (D9).
                b'`' => {
                    in_word = true;
                    self.read_backticks(false, &mut word, &mut deferred_cmds);
                }
                // Operadores de control `;`, `;;`, `;&`, `;;&`.
                b';' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    let term = self.read_semi_op();
                    if matches!(
                        term,
                        Terminator::DoubleSemi | Terminator::SemiAmp | Terminator::DoubleSemiAmp
                    ) && let Some(OpenGroup::Case(state @ CaseState::InBody)) =
                        open_groups.last_mut()
                    {
                        *state = CaseState::ExpectPatternStart;
                    }
                    in_double_bracket = false;
                    flush_cmd(
                        term,
                        &mut words,
                        &mut words_quoted,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                        &mut pending_heredoc_assigned,
                        &mut last_closed_group,
                    );
                }
                // `|` y `|&` y `||`.
                b'|' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    let term = self.read_pipe_op();
                    flush_cmd(
                        term,
                        &mut words,
                        &mut words_quoted,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                        &mut pending_heredoc_assigned,
                        &mut last_closed_group,
                    );
                }
                // `&`, `&&`, `&>`, `&>>`.
                b'&' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'>') && !in_double_bracket {
                        self.pos = next + 1;
                        let next2 = self.skip_continuations_at(self.pos);
                        let op = if self.bytes.get(next2) == Some(&b'>') {
                            self.pos = next2 + 1;
                            RedirectOp::AndAppend
                        } else {
                            RedirectOp::AndOut
                        };
                        self.read_redirect(
                            None,
                            op,
                            &mut redirects,
                            &mut pending_heredocs,
                            &mut deferred_cmds,
                        );
                    } else {
                        let term = self.read_amp_op();
                        flush_cmd(
                            term,
                            &mut words,
                            &mut words_quoted,
                            &mut redirects,
                            &mut scope_cmds,
                            &mut pending_heredocs,
                            &mut pending_heredoc_assigned,
                            &mut last_closed_group,
                        );
                    }
                }
                // `(` y `((…))`.
                b'(' => {
                    // Patrón de `case` abierto opcionalmente con `(`: `case x in (x) ...`.
                    if !in_word
                        && let Some(OpenGroup::Case(state @ CaseState::ExpectPatternStart)) =
                            open_groups.last_mut()
                    {
                        *state = CaseState::InPattern;
                        self.pos += 1;
                        flush_cmd(
                            Terminator::LParen,
                            &mut words,
                            &mut words_quoted,
                            &mut redirects,
                            &mut scope_cmds,
                            &mut pending_heredocs,
                            &mut pending_heredoc_assigned,
                            &mut last_closed_group,
                        );
                        continue;
                    }
                    let is_extglob = in_word
                        && !word_quoted
                        && word
                            .as_bytes()
                            .last()
                            .is_some_and(|&c| matches!(c, b'@' | b'*' | b'+' | b'?' | b'!'));
                    if !in_word {
                        let next = self.skip_continuations_at(self.pos + 1);
                        if self.bytes.get(next) == Some(&b'(') {
                            let saved = self.pos;
                            self.pos = next + 1;
                            if self.try_read_arith_command(&mut deferred_cmds) {
                                // D8: al cerrarse `((…))` termina el comando.
                                flush_cmd(
                                    Terminator::RParen,
                                    &mut words,
                                    &mut words_quoted,
                                    &mut redirects,
                                    &mut scope_cmds,
                                    &mut pending_heredocs,
                                    &mut pending_heredoc_assigned,
                                    &mut last_closed_group,
                                );
                                continue;
                            }
                            if *self.truncated {
                                break;
                            }
                            // No cerró con `))`: eran subshells anidadas `((cmd); ...)`.
                            self.pos = saved;
                        }
                    }
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    if is_extglob {
                        extglob_depth += 1;
                    }
                    self.pos += 1;
                    flush_cmd(
                        Terminator::LParen,
                        &mut words,
                        &mut words_quoted,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                        &mut pending_heredoc_assigned,
                        &mut last_closed_group,
                    );
                    open_groups.push(OpenGroup::Subshell {
                        start_idx: scope_cmds.len(),
                    });
                }
                // `)`.
                b')' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut words_quoted,
                        &redirects,
                        scope_cmds.len(),
                        &mut in_double_bracket,
                        &mut open_groups,
                        &mut brace_starts,
                        &mut last_closed_group,
                    );
                    extglob_depth = extglob_depth.saturating_sub(1);
                    match open_groups.last_mut() {
                        Some(OpenGroup::Case(state @ CaseState::InPattern)) => {
                            // `)` de un patrón de `case`: nunca cierra una subshell ni `$(…)`.
                            *state = CaseState::InBody;
                            self.pos += 1;
                            flush_cmd(
                                Terminator::RParen,
                                &mut words,
                                &mut words_quoted,
                                &mut redirects,
                                &mut scope_cmds,
                                &mut pending_heredocs,
                                &mut pending_heredoc_assigned,
                                &mut last_closed_group,
                            );
                        }
                        Some(OpenGroup::Subshell { .. }) => {
                            let Some(OpenGroup::Subshell { start_idx }) = open_groups.pop() else {
                                unreachable!();
                            };
                            self.pos += 1;
                            flush_cmd(
                                Terminator::RParen,
                                &mut words,
                                &mut words_quoted,
                                &mut redirects,
                                &mut scope_cmds,
                                &mut pending_heredocs,
                                &mut pending_heredoc_assigned,
                                &mut last_closed_group,
                            );
                            if start_idx < scope_cmds.len() {
                                last_closed_group = Some(start_idx);
                            }
                        }
                        None if stop_on_rparen => {
                            flush_cmd(
                                Terminator::End,
                                &mut words,
                                &mut words_quoted,
                                &mut redirects,
                                &mut scope_cmds,
                                &mut pending_heredocs,
                                &mut pending_heredoc_assigned,
                                &mut last_closed_group,
                            );
                            self.pos += 1;
                            closed_rparen = true;
                            break;
                        }
                        _ => {
                            self.pos += 1;
                            flush_cmd(
                                Terminator::RParen,
                                &mut words,
                                &mut words_quoted,
                                &mut redirects,
                                &mut scope_cmds,
                                &mut pending_heredocs,
                                &mut pending_heredoc_assigned,
                                &mut last_closed_group,
                            );
                        }
                    }
                }
                // `<` y `>`: sustituciones de proceso `<(…)` / `>(…)`, o redirecciones (salvo en `[[ … ]]`).
                b'<' | b'>' => {
                    // Punto 4: si la palabra en curso es `]]`, cerrarla ANTES de consultar
                    // `in_double_bracket` para que `[[ a == a ]]>out` y `[[ a == a ]]<<'EOF'`
                    // cierren el contexto y lean una redirección normal.
                    if in_double_bracket {
                        if in_word && !word_quoted && word == "]]" {
                            flush_word(
                                &mut word,
                                &mut in_word,
                                &mut word_quoted,
                                &mut words,
                                &mut words_quoted,
                                &redirects,
                                scope_cmds.len(),
                                &mut in_double_bracket,
                                &mut open_groups,
                                &mut brace_starts,
                                &mut last_closed_group,
                            );
                        } else {
                            flush_word(
                                &mut word,
                                &mut in_word,
                                &mut word_quoted,
                                &mut words,
                                &mut words_quoted,
                                &redirects,
                                scope_cmds.len(),
                                &mut in_double_bracket,
                                &mut open_groups,
                                &mut brace_starts,
                                &mut last_closed_group,
                            );
                            in_word = true;
                            word.push(b as char);
                            self.pos += 1;
                            continue;
                        }
                    }
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'(') {
                        let sub_start = self.pos;
                        in_word = true;
                        if let Some(end_pos) = self.lookup_seen_sub(sub_start, false) {
                            self.pos = end_pos;
                            word.push_str("$(...)");
                        } else {
                            self.pos = next + 1;
                            self.read_cmd_sub(&mut word, &mut deferred_cmds);
                            self.record_seen_sub(sub_start, false, self.pos);
                        }
                        continue;
                    }
                    // Comprobar descriptor numérico o `{nombre}` pegado delante (D8).
                    let fd = if in_word && !word_quoted && is_redirect_fd(&word) {
                        in_word = false;
                        word_quoted = false;
                        Some(std::mem::take(&mut word))
                    } else {
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut word_quoted,
                            &mut words,
                            &mut words_quoted,
                            &redirects,
                            scope_cmds.len(),
                            &mut in_double_bracket,
                            &mut open_groups,
                            &mut brace_starts,
                            &mut last_closed_group,
                        );
                        None
                    };
                    let op = self.read_redirect_op(b);
                    self.read_redirect(
                        fd,
                        op,
                        &mut redirects,
                        &mut pending_heredocs,
                        &mut deferred_cmds,
                    );
                }
                // Cualquier otro carácter de palabra (incluidos `\r`, `\v`, `\f` y espacios Unicode).
                _ => {
                    in_word = true;
                    if b.is_ascii() {
                        word.push(b as char);
                        self.pos += 1;
                    } else if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
            }
        }

        if !*self.truncated {
            flush_word(
                &mut word,
                &mut in_word,
                &mut word_quoted,
                &mut words,
                &mut words_quoted,
                &redirects,
                scope_cmds.len(),
                &mut in_double_bracket,
                &mut open_groups,
                &mut brace_starts,
                &mut last_closed_group,
            );
            flush_cmd(
                Terminator::End,
                &mut words,
                &mut words_quoted,
                &mut redirects,
                &mut scope_cmds,
                &mut pending_heredocs,
                &mut pending_heredoc_assigned,
                &mut last_closed_group,
            );
        }

        out.extend(scope_cmds);
        out.extend(deferred_cmds);
        closed_rparen
    }

    fn read_semi_op(&mut self) -> Terminator {
        self.pos += 1;
        let p1 = self.skip_continuations_at(self.pos);
        match self.bytes.get(p1) {
            Some(&b';') => {
                self.pos = p1 + 1;
                let p2 = self.skip_continuations_at(self.pos);
                if self.bytes.get(p2) == Some(&b'&') {
                    self.pos = p2 + 1;
                    Terminator::DoubleSemiAmp
                } else {
                    Terminator::DoubleSemi
                }
            }
            Some(&b'&') => {
                self.pos = p1 + 1;
                Terminator::SemiAmp
            }
            _ => Terminator::Semi,
        }
    }

    fn read_pipe_op(&mut self) -> Terminator {
        self.pos += 1;
        let p1 = self.skip_continuations_at(self.pos);
        match self.bytes.get(p1) {
            Some(&b'|') => {
                self.pos = p1 + 1;
                Terminator::Or
            }
            Some(&b'&') => {
                self.pos = p1 + 1;
                Terminator::PipeAnd
            }
            _ => Terminator::Pipe,
        }
    }

    fn read_amp_op(&mut self) -> Terminator {
        self.pos += 1;
        let p1 = self.skip_continuations_at(self.pos);
        if self.bytes.get(p1) == Some(&b'&') {
            self.pos = p1 + 1;
            Terminator::And
        } else {
            Terminator::Amp
        }
    }

    fn read_redirect_op(&mut self, first: u8) -> RedirectOp {
        self.pos += 1;
        let p1 = self.skip_continuations_at(self.pos);
        if first == b'<' {
            match self.bytes.get(p1) {
                Some(&b'<') => {
                    self.pos = p1 + 1;
                    let p2 = self.skip_continuations_at(self.pos);
                    match self.bytes.get(p2) {
                        Some(&b'<') => {
                            self.pos = p2 + 1;
                            RedirectOp::HereString
                        }
                        Some(&b'-') => {
                            self.pos = p2 + 1;
                            RedirectOp::HereDocStrip
                        }
                        _ => RedirectOp::HereDoc,
                    }
                }
                Some(&b'&') => {
                    self.pos = p1 + 1;
                    RedirectOp::DupIn
                }
                Some(&b'>') => {
                    self.pos = p1 + 1;
                    RedirectOp::InOut
                }
                _ => RedirectOp::In,
            }
        } else {
            match self.bytes.get(p1) {
                Some(&b'>') => {
                    self.pos = p1 + 1;
                    RedirectOp::Append
                }
                Some(&b'|') => {
                    self.pos = p1 + 1;
                    RedirectOp::Clobber
                }
                Some(&b'&') => {
                    self.pos = p1 + 1;
                    RedirectOp::DupOut
                }
                _ => RedirectOp::Out,
            }
        }
    }

    fn read_redirect(
        &mut self,
        fd: Option<String>,
        op: RedirectOp,
        redirects: &mut Vec<Redirect>,
        pending_heredocs: &mut Vec<PendingHereDoc>,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        // Saltar espacios y tabuladores (y continuaciones de línea) entre operador y destino.
        loop {
            self.skip_continuations();
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }

        if matches!(op, RedirectOp::HereDoc | RedirectOp::HereDocStrip) {
            let (delim, quoted) = self.read_heredoc_delimiter();
            let redir_idx = redirects.len();
            redirects.push(Redirect {
                fd,
                op,
                target: delim.clone(),
                heredoc: None,
                synthetic: false,
            });
            pending_heredocs.push(PendingHereDoc {
                cmd_idx: None,
                redir_idx,
                delim,
                strip_tabs: op == RedirectOp::HereDocStrip,
                quoted,
            });
        } else {
            let target = self.read_single_word(deferred_cmds);
            redirects.push(Redirect {
                fd,
                op,
                target,
                heredoc: None,
                synthetic: false,
            });
        }
    }

    /// Lee una única palabra (destino de una redirección) con todas las reglas de palabras.
    fn read_single_word(&mut self, deferred_cmds: &mut Vec<SimpleCommand>) -> String {
        let mut word = String::new();
        let mut word_quoted = false;
        while !*self.truncated {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                break;
            }
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' => break,
                b'<' | b'>' => {
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'(') {
                        let sub_start = self.pos;
                        if let Some(end_pos) = self.lookup_seen_sub(sub_start, false) {
                            self.pos = end_pos;
                            word.push_str("$(...)");
                        } else {
                            self.pos = next + 1;
                            self.read_cmd_sub(&mut word, deferred_cmds);
                            self.record_seen_sub(sub_start, false, self.pos);
                        }
                    } else {
                        break;
                    }
                }
                b'\'' => {
                    word_quoted = true;
                    self.read_single_quoted(&mut word);
                }
                b'"' => {
                    word_quoted = true;
                    self.read_double_quoted(&mut word, deferred_cmds);
                }
                b'\\' => {
                    word_quoted = true;
                    self.pos += 1;
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
                b'$' => {
                    self.read_dollar(false, &mut word, &mut word_quoted, deferred_cmds);
                }
                b'`' => {
                    self.read_backticks(false, &mut word, deferred_cmds);
                }
                _ => {
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
            }
        }
        word
    }

    /// Lee el delimitador de un here-doc y devuelve `(delimitador_sin_comillas, estaba_entre_comillas)`.
    /// Punto 6a: dentro de comillas dobles del delimitador, `\` se quita solo ante `$`, `` ` ``,
    /// `"`, `\` y salto de línea (no aplica D3: el delimitador se compara literal).
    fn read_heredoc_delimiter(&mut self) -> (String, bool) {
        let mut delim = String::new();
        let mut quoted = false;
        while !*self.truncated && self.pos < self.bytes.len() {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                break;
            }
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' => break,
                b'\'' => {
                    quoted = true;
                    self.read_single_quoted(&mut delim);
                }
                b'"' => {
                    quoted = true;
                    self.read_heredoc_double_quoted_delim(&mut delim);
                }
                b'\\' => {
                    quoted = true;
                    self.pos += 1;
                    if let Some(ch) = self.bump_char() {
                        delim.push(ch);
                    }
                }
                b'$' => {
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'\'') {
                        quoted = true;
                        self.pos = next;
                        self.read_ansi_c_quoted(&mut delim);
                    } else if self.bytes.get(next) == Some(&b'"') {
                        quoted = true;
                        self.pos = next;
                        self.read_heredoc_double_quoted_delim(&mut delim);
                    } else {
                        delim.push('$');
                        self.pos += 1;
                    }
                }
                _ => {
                    if let Some(ch) = self.bump_char() {
                        delim.push(ch);
                    }
                }
            }
        }
        (delim, quoted)
    }

    /// Lee la parte entre comillas dobles de un delimitador de here-doc (reglas POSIX: `\` solo
    /// desaparece ante `$`, `` ` ``, `"`, `\` y `\n`).
    fn read_heredoc_double_quoted_delim(&mut self, delim: &mut String) {
        self.pos += 1; // salta `"` de apertura
        while !*self.truncated && self.pos < self.bytes.len() {
            if !self.charge(1) {
                break;
            }
            let c = self.bytes[self.pos];
            if c == b'"' {
                self.pos += 1;
                break;
            }
            if c == b'\\' {
                if let Some(&next) = self.bytes.get(self.pos + 1) {
                    if next == b'\n' {
                        self.pos += 2;
                        continue;
                    }
                    if matches!(next, b'$' | b'`' | b'"' | b'\\') {
                        delim.push(next as char);
                        self.pos += 2;
                        continue;
                    }
                }
                delim.push('\\');
                self.pos += 1;
                continue;
            }
            if let Some(ch) = self.bump_char() {
                delim.push(ch);
            }
        }
    }

    fn read_single_quoted(&mut self, word: &mut String) {
        self.pos += 1; // salta `'` de apertura
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\'' {
            self.pos += 1;
        }
        if !self.charge(self.pos.saturating_sub(start) + 1) {
            return;
        }
        word.push_str(&self.src[start..self.pos]);
        if self.pos < self.bytes.len() {
            self.pos += 1; // salta `'` de cierre
        }
    }

    /// Comillas dobles `"…"` (D3: `\` se quita ante cualquier carácter, más `\<LF>`).
    fn read_double_quoted(&mut self, word: &mut String, deferred_cmds: &mut Vec<SimpleCommand>) {
        self.pos += 1; // salta `"` de apertura
        while !*self.truncated && self.pos < self.bytes.len() {
            if !self.charge(1) {
                return;
            }
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return;
                }
                b'\\' => {
                    if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                        self.pos += 2;
                        continue;
                    }
                    self.pos += 1;
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
                b'$' => {
                    let mut dummy_q = true;
                    self.read_dollar(true, word, &mut dummy_q, deferred_cmds);
                }
                b'`' => {
                    self.read_backticks(true, word, deferred_cmds);
                }
                _ => {
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
            }
        }
    }

    /// Lee una construcción iniciada por `$`. Cuando `in_double_quotes` es verdadero, `$'` y `$"`
    /// no abren comillas y `${…}` / `$((…))` heredan el contexto de comillas dobles (punto 2).
    fn read_dollar(
        &mut self,
        in_double_quotes: bool,
        word: &mut String,
        word_quoted: &mut bool,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        let sub_start = self.pos;
        let next = self.skip_continuations_at(self.pos + 1);
        match self.bytes.get(next) {
            Some(&b'\'') if !in_double_quotes => {
                *word_quoted = true;
                self.pos = next;
                self.read_ansi_c_quoted(word);
            }
            Some(&b'"') if !in_double_quotes => {
                *word_quoted = true;
                self.pos = next;
                self.read_double_quoted(word, deferred_cmds);
            }
            Some(&b'(') => {
                if let Some(end_pos) = self.lookup_seen_sub(sub_start, in_double_quotes) {
                    self.pos = end_pos;
                    word.push_str("$(...)");
                    return;
                }
                let next2 = self.skip_continuations_at(next + 1);
                if self.bytes.get(next2) == Some(&b'(') {
                    // Punto 1 (r1) + menor (r2): lectura tentativa de `$((…))`; si no cierra con
                    // `))`, recordar `(sub_start, in_double_quotes)` en `failed_arith` y volver
                    // atrás para leer como sustitución `$(` + `(…)`.
                    let after_first_lparen = next + 1;
                    let arith_key = (sub_start, in_double_quotes);
                    if !self.failed_arith.contains(&arith_key) {
                        self.pos = next2 + 1;
                        if self.try_read_arith_expansion(in_double_quotes, deferred_cmds) {
                            word.push_str("$(...)");
                            self.record_seen_sub(sub_start, in_double_quotes, self.pos);
                            return;
                        }
                        if *self.truncated {
                            return;
                        }
                        self.failed_arith.insert(arith_key);
                    }
                    self.pos = after_first_lparen;
                    self.read_cmd_sub(word, deferred_cmds);
                    self.record_seen_sub(sub_start, in_double_quotes, self.pos);
                } else {
                    self.pos = next + 1;
                    self.read_cmd_sub(word, deferred_cmds);
                    self.record_seen_sub(sub_start, in_double_quotes, self.pos);
                }
            }
            Some(&b'{') => {
                self.pos = next + 1;
                self.read_param_expansion(in_double_quotes, word, deferred_cmds);
            }
            _ => {
                word.push('$');
                self.pos += 1;
            }
        }
    }

    /// `$'…'` (D7, punto 3): primero delimita el tramo hasta la primera `'` no precedida de `\`
    /// (mirando pares `\X`), y recién después decodifica las secuencias dentro de ese tramo para
    /// que ninguna secuencia (`\c`, `\x`, `\u`, `\U`, `\NNN`) pueda consumir más allá del cierre.
    fn read_ansi_c_quoted(&mut self, word: &mut String) {
        self.pos += 1; // salta `'` de apertura
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\'' {
                break;
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos < self.bytes.len() {
                    let _ = self.bump_char();
                }
                continue;
            }
            self.pos += 1;
        }
        let end = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'\'' {
            self.pos += 1; // salta `'` de cierre
        }
        if !self.charge(end.saturating_sub(start) + 1) {
            return;
        }
        let content = &self.src[start..end];
        let cbytes = content.as_bytes();
        let mut raw: Vec<u8> = Vec::with_capacity(cbytes.len());
        let mut i = 0;
        while i < cbytes.len() {
            let b = cbytes[i];
            if b != b'\\' {
                raw.push(b);
                i += 1;
                continue;
            }
            // Secuencia de escape `\` dentro del tramo delimitado.
            i += 1;
            if i >= cbytes.len() {
                raw.push(b'\\');
                break;
            }
            let esc = cbytes[i];
            match esc {
                b'\\' => {
                    raw.push(b'\\');
                    i += 1;
                }
                b'\'' => {
                    raw.push(b'\'');
                    i += 1;
                }
                b'"' => {
                    raw.push(b'"');
                    i += 1;
                }
                b'?' => {
                    raw.push(b'?');
                    i += 1;
                }
                b'a' => {
                    raw.push(0x07);
                    i += 1;
                }
                b'b' => {
                    raw.push(0x08);
                    i += 1;
                }
                b'e' | b'E' => {
                    raw.push(0x1b);
                    i += 1;
                }
                b'f' => {
                    raw.push(0x0c);
                    i += 1;
                }
                b'n' => {
                    raw.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    raw.push(b'\r');
                    i += 1;
                }
                b't' => {
                    raw.push(b'\t');
                    i += 1;
                }
                b'v' => {
                    raw.push(0x0b);
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut val: u32 = 0;
                    for _ in 0..3 {
                        if let Some(&d) = cbytes.get(i)
                            && (b'0'..=b'7').contains(&d)
                        {
                            val = (val << 3) | u32::from(d - b'0');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    let byte = (val & 0xFF) as u8;
                    if byte == 0 {
                        break;
                    }
                    raw.push(byte);
                }
                b'x' => {
                    i += 1;
                    let (val, count) = read_hex_digits_slice(cbytes, &mut i, 2);
                    if count == 0 {
                        raw.extend_from_slice(b"\\x");
                    } else {
                        let byte = (val & 0xFF) as u8;
                        if byte == 0 {
                            break;
                        }
                        raw.push(byte);
                    }
                }
                b'u' | b'U' => {
                    let max_digits = if esc == b'u' { 4 } else { 8 };
                    i += 1;
                    let (val, count) = read_hex_digits_slice(cbytes, &mut i, max_digits);
                    if count == 0 {
                        raw.push(b'\\');
                        raw.push(esc);
                    } else if val == 0 {
                        break;
                    } else {
                        let ch = char::from_u32(val).unwrap_or(char::REPLACEMENT_CHARACTER);
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
                b'c' => {
                    i += 1;
                    if let Some(&ctrl_src) = cbytes.get(i) {
                        i += 1;
                        if ctrl_src == b'\\' && cbytes.get(i) == Some(&b'\\') {
                            // `\c\\` en bash produce 0x1c consumiendo ambas barras.
                            i += 1;
                        }
                        let ctrl = if ctrl_src == b'?' {
                            0x7f
                        } else {
                            ctrl_src.to_ascii_uppercase() ^ 0x40
                        };
                        if ctrl == 0 {
                            break;
                        }
                        raw.push(ctrl);
                    } else {
                        raw.extend_from_slice(b"\\c");
                    }
                }
                _ => {
                    // `\` + otro carácter conserva la barra.
                    raw.push(b'\\');
                    if let Some(ch) = content[i..].chars().next() {
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += ch.len_utf8();
                    }
                }
            }
        }
        word.push_str(&String::from_utf8_lossy(&raw));
    }

    /// Sustitución de comando `$(…)` o de proceso `<(…)` / `>(…)` (D9, D11).
    fn read_cmd_sub(&mut self, word: &mut String, deferred_cmds: &mut Vec<SimpleCommand>) {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        let saved_depth = self.depth;
        let saved_comments = self.comments_enabled;
        self.depth = next_depth;
        self.comments_enabled = true;
        self.parse_scope(true, deferred_cmds);
        self.depth = saved_depth;
        self.comments_enabled = saved_comments;
        word.push_str("$(...)");
    }

    /// Comillas invertidas `` `…` `` (D9, D11): `` \` `` no cierra y el contenido se desescapa
    /// antes de partirlo.
    fn read_backticks(
        &mut self,
        in_double_quotes: bool,
        word: &mut String,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        let sub_start = self.pos;
        if let Some(end_pos) = self.lookup_seen_sub(sub_start, in_double_quotes) {
            self.pos = end_pos;
            word.push_str("$(...)");
            return;
        }
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        self.pos += 1; // salta `` ` `` de apertura
        let mut inner = String::new();
        while !*self.truncated && self.pos < self.bytes.len() {
            if !self.charge(1) {
                return;
            }
            let b = self.bytes[self.pos];
            if b == b'`' {
                self.pos += 1;
                break;
            }
            if b == b'\\' {
                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                    self.pos += 2;
                    continue;
                }
                if let Some(&next) = self.bytes.get(self.pos + 1)
                    && (matches!(next, b'$' | b'`' | b'\\') || (in_double_quotes && next == b'"'))
                {
                    inner.push(next as char);
                    self.pos += 2;
                    continue;
                }
            }
            if let Some(ch) = self.bump_char() {
                inner.push(ch);
            }
        }
        let end_pos = self.pos;
        let mut sub = Lexer::new(
            &inner,
            next_depth,
            true,
            self.single_quote_in_dq_param,
            self.truncated,
            self.ambiguous,
            self.budget,
            None,
        );
        sub.parse_scope(false, deferred_cmds);
        word.push_str("$(...)");
        self.record_seen_sub(sub_start, in_double_quotes, end_pos);
    }

    /// Lectura tentativa de expansión aritmética `$((…))` (D4, D8, D9, D11, puntos 1 y 2).
    /// Devuelve `true` solo si cerró con `))`; si aparece un `)` a nivel 0 no seguido de `)` o se
    /// llega a EOF sin cerrar `))`, devuelve `false` para que el llamador retroceda y lea como
    /// `$(` + `(…)`.
    fn try_read_arith_expansion(
        &mut self,
        in_double_quotes: bool,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) -> bool {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return false;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        let mut local_deferred: Vec<SimpleCommand> = Vec::new();
        let mut paren_depth: usize = 0;
        let mut closed_arith = false;
        while !*self.truncated {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                break;
            }
            match self.bytes[self.pos] {
                b'(' => {
                    paren_depth += 1;
                    if self.depth + paren_depth > MAX_DEPTH {
                        *self.truncated = true;
                        break;
                    }
                    self.pos += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        let next = self.skip_continuations_at(self.pos + 1);
                        if self.bytes.get(next) == Some(&b')') {
                            self.pos = next + 1;
                            closed_arith = true;
                        }
                        break;
                    }
                    paren_depth -= 1;
                    self.pos += 1;
                }
                b'\\' => {
                    self.pos += 1;
                    let _ = self.bump_char();
                }
                b'\'' => {
                    if in_double_quotes {
                        // Punto 2: dentro de `"$((…))"`, `'` es literal.
                        self.pos += 1;
                    } else {
                        let mut dummy = String::new();
                        self.read_single_quoted(&mut dummy);
                    }
                }
                b'"' => {
                    let mut dummy = String::new();
                    self.read_double_quoted(&mut dummy, &mut local_deferred);
                }
                b'$' => {
                    let mut dummy = String::new();
                    let mut q = false;
                    self.read_dollar(in_double_quotes, &mut dummy, &mut q, &mut local_deferred);
                }
                b'`' => {
                    let mut dummy = String::new();
                    self.read_backticks(in_double_quotes, &mut dummy, &mut local_deferred);
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        self.depth = saved_depth;
        if closed_arith && !*self.truncated {
            deferred_cmds.extend(local_deferred);
        }
        closed_arith && !*self.truncated
    }

    /// Comando aritmético `((…))` (D4, D8, D11). Devuelve `true` si cerró con `))` (o llegó a
    /// EOF sin un `)` suelto); devuelve `false` si encontró un `)` que no cierra `))` (p. ej.
    /// subshells anidadas `((cmd); other)`).
    fn try_read_arith_command(&mut self, deferred_cmds: &mut Vec<SimpleCommand>) -> bool {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return false;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        let mut local_deferred: Vec<SimpleCommand> = Vec::new();
        let mut paren_depth: usize = 0;
        let mut closed_arith = true;
        while !*self.truncated {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                closed_arith = false;
                break;
            }
            match self.bytes[self.pos] {
                b'(' => {
                    paren_depth += 1;
                    if self.depth + paren_depth > MAX_DEPTH {
                        *self.truncated = true;
                        closed_arith = false;
                        break;
                    }
                    self.pos += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        let next = self.skip_continuations_at(self.pos + 1);
                        if self.bytes.get(next) == Some(&b')') {
                            self.pos = next + 1;
                            break;
                        }
                        // No era `))`: eran subshells anidadas.
                        closed_arith = false;
                        break;
                    }
                    paren_depth -= 1;
                    self.pos += 1;
                }
                b'\\' => {
                    self.pos += 1;
                    let _ = self.bump_char();
                }
                b'\'' => {
                    let mut dummy = String::new();
                    self.read_single_quoted(&mut dummy);
                }
                b'"' => {
                    let mut dummy = String::new();
                    self.read_double_quoted(&mut dummy, &mut local_deferred);
                }
                b'$' => {
                    let mut dummy = String::new();
                    let mut q = false;
                    self.read_dollar(false, &mut dummy, &mut q, &mut local_deferred);
                }
                b'`' => {
                    let mut dummy = String::new();
                    self.read_backticks(false, &mut dummy, &mut local_deferred);
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        self.depth = saved_depth;
        if closed_arith && !*self.truncated {
            deferred_cmds.extend(local_deferred);
        }
        closed_arith && !*self.truncated
    }

    /// Expansión de parámetro `${…}` (D4, D11, punto 2): `#` nunca abre comentario; cuando está
    /// dentro de comillas dobles, `'` es literal y las comillas invertidas desescapar `\"`.
    fn read_param_expansion(
        &mut self,
        in_double_quotes: bool,
        word: &mut String,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        word.push_str("${");
        while !*self.truncated {
            self.skip_continuations();
            if *self.truncated || self.pos >= self.bytes.len() {
                break;
            }
            if !self.charge(1) {
                break;
            }
            match self.bytes[self.pos] {
                b'}' => {
                    word.push('}');
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
                b'\'' => {
                    if in_double_quotes {
                        // Punto 3 (r2): `'` dentro de `"${…}"` es ambiguo entre `zsh`/`bash` 5
                        // (`:-`) y `bash` 3.2/`bash` 5 (`#`/`%`/`/`). Se marca `ambiguous` para
                        // entregar la unión de ambas lecturas.
                        *self.ambiguous = true;
                        if self.single_quote_in_dq_param {
                            self.read_single_quoted(word);
                        } else {
                            word.push('\'');
                            self.pos += 1;
                        }
                    } else {
                        self.read_single_quoted(word);
                    }
                }
                b'"' => {
                    self.read_double_quoted(word, deferred_cmds);
                }
                b'$' => {
                    if in_double_quotes {
                        let next = self.skip_continuations_at(self.pos + 1);
                        if self.bytes.get(next) == Some(&b'\'') {
                            *self.ambiguous = true;
                            if self.single_quote_in_dq_param {
                                self.pos = next;
                                self.read_ansi_c_quoted(word);
                                continue;
                            }
                        }
                    }
                    let mut q = false;
                    self.read_dollar(in_double_quotes, word, &mut q, deferred_cmds);
                }
                b'`' => {
                    self.read_backticks(in_double_quotes, word, deferred_cmds);
                }
                _ => {
                    if let Some(ch) = self.bump_char() {
                        word.push(ch);
                    }
                }
            }
        }
        self.depth = saved_depth;
    }

    /// Consume en orden los cuerpos de los here-docs pendientes tras un `\n` (D10, puntos 6c y 8).
    fn consume_heredocs(
        &mut self,
        pending: &mut Vec<PendingHereDoc>,
        scope_cmds: &mut [SimpleCommand],
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        let items = std::mem::take(pending);
        for ph in items {
            if *self.truncated {
                break;
            }
            let body = self.read_heredoc_body(&ph.delim, ph.strip_tabs, ph.quoted);
            if *self.truncated {
                break;
            }
            let next_depth = self.depth + 1;
            if !self.enter_nested(next_depth) {
                break;
            }
            // Punto 8 (r1) + punto 2 (r2): cada sustitución de este cuerpo se analiza y entrega
            // UNA sola vez por contexto `(start, in_double_quotes)` aunque la encuentren varias
            // lecturas (con `#`, sin `#` y cruda).
            let mut seen_subs: HashMap<SeenSubKey, usize> = HashMap::new();
            // Lectura 1 (con comentarios `#`, por si el cuerpo va a un shell).
            {
                let mut sub = Lexer::new(
                    &body,
                    next_depth,
                    true,
                    self.single_quote_in_dq_param,
                    self.truncated,
                    self.ambiguous,
                    self.budget,
                    Some(&mut seen_subs),
                );
                sub.parse_scope(false, deferred_cmds);
            }
            // Punto 6c: lectura 2 con `#` como carácter cualquiera (por si va a `psql`, `lua`,
            // `python3`…); solo necesaria cuando el cuerpo contiene `#`.
            if !*self.truncated && body.contains('#') {
                let mut sub = Lexer::new(
                    &body,
                    next_depth,
                    false,
                    self.single_quote_in_dq_param,
                    self.truncated,
                    self.ambiguous,
                    self.budget,
                    Some(&mut seen_subs),
                );
                sub.parse_scope(false, deferred_cmds);
            }
            // D10.5: si el delimitador no tenía comillas, extraer además `$(…)` y `` `…` ``
            // sin atender a comillas ni a `#` (saltando en O(1) las ya entregadas con el mismo
            // contexto `in_double_quotes = false`).
            if !ph.quoted && !*self.truncated && (body.contains('$') || body.contains('`')) {
                let mut sub = Lexer::new(
                    &body,
                    next_depth,
                    true,
                    self.single_quote_in_dq_param,
                    self.truncated,
                    self.ambiguous,
                    self.budget,
                    Some(&mut seen_subs),
                );
                sub.scan_raw_substitutions_range(0, body.len(), deferred_cmds);
            }
            if let Some(cmd_idx) = ph.cmd_idx
                && let Some(cmd) = scope_cmds.get_mut(cmd_idx)
                && let Some(redir) = cmd.redirects.get_mut(ph.redir_idx)
            {
                redir.heredoc = Some(HereDoc {
                    body,
                    quoted: ph.quoted,
                });
            }
        }
    }

    /// Lee el cuerpo de un here-doc hasta la línea que coincide exactamente con `delim` (D10.3,
    /// punto 6b).
    fn read_heredoc_body(&mut self, delim: &str, strip_tabs: bool, quoted: bool) -> String {
        let mut body = String::new();
        while !*self.truncated && self.pos < self.bytes.len() {
            if quoted {
                let line_start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                let line = &self.src[line_start..self.pos];
                let has_nl = self.pos < self.bytes.len() && self.bytes[self.pos] == b'\n';
                if has_nl {
                    self.pos += 1;
                }
                if !self.charge(line.len() + usize::from(has_nl)) {
                    break;
                }
                let cmp = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                if cmp == delim {
                    break;
                }
                body.push_str(cmp);
                if has_nl {
                    body.push('\n');
                }
            } else {
                // Punto 6b: con delimitador sin comillas, primero se une la línea lógica (`\` + LF)
                // y recién después se quitan los tabuladores iniciales de la línea lógica.
                let mut logical = String::new();
                let mut ended_with_nl = false;
                loop {
                    let line_start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    let line = &self.src[line_start..self.pos];
                    let has_nl = self.pos < self.bytes.len() && self.bytes[self.pos] == b'\n';
                    if has_nl {
                        self.pos += 1;
                    }
                    if !self.charge(line.len() + usize::from(has_nl)) {
                        break;
                    }
                    if has_nl && has_odd_trailing_backslashes(line) {
                        logical.push_str(&line[..line.len() - 1]);
                        if self.pos >= self.bytes.len() {
                            break;
                        }
                        continue;
                    }
                    logical.push_str(line);
                    ended_with_nl = has_nl;
                    break;
                }
                if *self.truncated {
                    break;
                }
                let cmp = if strip_tabs {
                    logical.trim_start_matches('\t')
                } else {
                    logical.as_str()
                };
                if cmp == delim {
                    break;
                }
                body.push_str(cmp);
                if ended_with_nl {
                    body.push('\n');
                }
            }
        }
        body
    }

    /// Busca `$(…)` y `` `…` `` en `self.src[start..end]` sin atender a comillas ni a `#` (D4 para
    /// comentarios y D10.5 para cuerpos de here-doc sin comillas). Respeta `seen_subs` en el nivel
    /// raíz para no duplicar sustituciones ya entregadas (punto 8).
    fn scan_raw_substitutions_range(
        &mut self,
        start: usize,
        end: usize,
        out: &mut Vec<SimpleCommand>,
    ) {
        if *self.truncated || start >= end {
            return;
        }
        let slice = &self.src[start..end];
        if !slice.contains('$') && !slice.contains('`') {
            return;
        }
        let saved_pos = self.pos;
        // B.2: no recortamos `self.src` al fin de la línea (`end`), solo acotamos el inicio de
        // cada sustitución a `start..end`. Así una sustitución que empieza dentro de un comentario
        // de un here-doc y cierra en una línea siguiente se lee entera y anota su fin real en
        // `seen_subs`, sin perder el cierre ni duplicar sustituciones de una sola línea.
        self.pos = start;
        while !*self.truncated && self.pos < end {
            if !self.charge(1) {
                break;
            }
            match self.bytes[self.pos] {
                b'$' => {
                    let sub_start = self.pos;
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'(') {
                        if let Some(end_pos) = self.lookup_seen_sub(sub_start, false) {
                            self.pos = end_pos;
                            continue;
                        }
                        let next2 = self.skip_continuations_at(next + 1);
                        let mut dummy = String::new();
                        if self.bytes.get(next2) == Some(&b'(') {
                            let after_first_lparen = next + 1;
                            let arith_key = (sub_start, false);
                            let mut matched_arith = false;
                            if !self.failed_arith.contains(&arith_key) {
                                self.pos = next2 + 1;
                                if self.try_read_arith_expansion(false, out) {
                                    self.record_seen_sub(sub_start, false, self.pos);
                                    matched_arith = true;
                                } else if !*self.truncated {
                                    self.failed_arith.insert(arith_key);
                                }
                            }
                            if !matched_arith && !*self.truncated {
                                self.pos = after_first_lparen;
                                self.read_cmd_sub(&mut dummy, out);
                                self.record_seen_sub(sub_start, false, self.pos);
                            }
                        } else {
                            self.pos = next + 1;
                            self.read_cmd_sub(&mut dummy, out);
                            self.record_seen_sub(sub_start, false, self.pos);
                        }
                    } else {
                        self.pos += 1;
                    }
                }
                b'`' => {
                    let mut dummy = String::new();
                    self.read_backticks(false, &mut dummy, out);
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        self.pos = saved_pos;
    }
}

/// Verdadero si no hubo redirecciones delante y `words` solo contiene prefijos compuestos sin
/// comillas que dejan la siguiente palabra en posición de comando (`if`, `then`, `do`,
/// `for <var> do`, `select <var> do`, `time [-p]`, `function <name>`, `coproc [name]`, `{`, `}`,
/// `fi`, `done`, `esac`, `!`, etc.).
fn is_at_cmd_pos(words: &[String], words_quoted: &[bool], redirects: &[Redirect]) -> bool {
    if !redirects.is_empty() {
        return false;
    }
    let is_unquoted = |idx: usize| !words_quoted.get(idx).copied().unwrap_or(false);
    let mut i = 0;
    while i < words.len() {
        if !is_unquoted(i) {
            return false;
        }
        match words[i].as_str() {
            "if" | "elif" | "while" | "until" | "then" | "do" | "else" | "!" | "{" | "}" | "fi"
            | "done" | "esac" => {
                i += 1;
            }
            "time" => {
                i += 1;
                // B.3: tras `time`, las opciones terminan en `--`; lo que sigue a `--` es el
                // comando (`time -- -p case` ejecuta `-p`, no abre `case`).
                while let Some(w) = words.get(i) {
                    if !is_unquoted(i) {
                        break;
                    }
                    if w == "-p" {
                        i += 1;
                    } else if w == "--" {
                        i += 1;
                        break;
                    } else {
                        break;
                    }
                }
            }
            "for" | "select" => {
                if words.get(i + 2).map(String::as_str) == Some("do") && is_unquoted(i + 2) {
                    i += 3;
                } else {
                    return false;
                }
            }
            "function" => {
                if i + 1 < words.len() {
                    i += 2;
                } else {
                    return false;
                }
            }
            "coproc" => {
                i += 1;
                if words.get(i + 1).map(String::as_str) == Some("{") && is_unquoted(i + 1) {
                    i += 1;
                }
            }
            _ => return false,
        }
    }
    true
}

fn read_hex_digits_slice(bytes: &[u8], i: &mut usize, max: usize) -> (u32, usize) {
    let mut val: u32 = 0;
    let mut count = 0;
    while count < max {
        let Some(&d) = bytes.get(*i) else {
            break;
        };
        let digit = match d {
            b'0'..=b'9' => u32::from(d - b'0'),
            b'a'..=b'f' => u32::from(d - b'a') + 10,
            b'A'..=b'F' => u32::from(d - b'A') + 10,
            _ => break,
        };
        val = (val << 4) | digit;
        *i += 1;
        count += 1;
    }
    (val, count)
}

fn has_odd_trailing_backslashes(s: &str) -> bool {
    let count = s.bytes().rev().take_while(|&b| b == b'\\').count();
    count % 2 == 1
}

fn is_redirect_fd(word: &str) -> bool {
    if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(inner) = word.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let bytes = inner.as_bytes();
        return !bytes.is_empty()
            && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_');
    }
    false
}

fn is_fd_dup_target(target: &str) -> bool {
    if target == "-" {
        return true;
    }
    let digits = target.strip_suffix('-').unwrap_or(target);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn words(src: &str) -> Vec<Vec<String>> {
        simple_commands(src)
    }

    #[test]
    fn splits_on_control_operators_and_keeps_quotes() {
        assert_eq!(
            words("git add -A && git commit -m 'un mensaje; con punto y coma' | cat"),
            vec![
                vec!["git", "add", "-A"],
                vec!["git", "commit", "-m", "un mensaje; con punto y coma"],
                vec!["cat"],
            ]
        );
    }

    #[test]
    fn substitutions_are_commands_too() {
        let cmds = words("echo \"$(aws iam create-user --user-name x)\" `kubectl get pods`");
        assert!(cmds.contains(&vec![
            "aws".to_owned(),
            "iam".into(),
            "create-user".into(),
            "--user-name".into(),
            "x".into()
        ]));
        assert!(cmds.contains(&vec!["kubectl".to_owned(), "get".into(), "pods".into()]));
    }

    /// Tabla unitaria de D1 a D12: palabras, redirecciones, terminador y todos los casos de la
    /// tabla del encargo y los controles que deben conservar su lectura.
    #[test]
    fn table_covers_d1_through_d12() {
        // D1/D8: redirecciones separadas de `words` y comando solo-redirección en `simple_commands`.
        let p = parse("gcloud iam service-accounts create bot > info");
        assert!(!p.truncated);
        assert_eq!(p.commands.len(), 1);
        assert_eq!(
            p.commands[0].words,
            vec!["gcloud", "iam", "service-accounts", "create", "bot"]
        );
        assert_eq!(p.commands[0].redirects.len(), 1);
        assert_eq!(p.commands[0].redirects[0].op, RedirectOp::Out);
        assert_eq!(p.commands[0].redirects[0].target, "info");
        assert_eq!(p.commands[0].terminator, Terminator::End);

        let p = parse("</bin/true aws iam create-user --user-name x");
        assert_eq!(
            p.commands[0].words,
            vec!["aws", "iam", "create-user", "--user-name", "x"]
        );
        assert_eq!(p.commands[0].redirects[0].op, RedirectOp::In);
        assert_eq!(p.commands[0].redirects[0].target, "/bin/true");

        let p = parse("az role assignment create --assignee a --role Owner > show");
        assert_eq!(
            p.commands[0].words,
            vec![
                "az",
                "role",
                "assignment",
                "create",
                "--assignee",
                "a",
                "--role",
                "Owner"
            ]
        );
        assert_eq!(p.commands[0].redirects[0].target, "show");

        // Solo redirección en `simple_commands` (D1).
        assert_eq!(words("> prod.db"), vec![vec![">", "prod.db"]]);

        // Redirecciones con descriptor numérico, `{nombre}`, pegadas y duplicaciones (D8).
        let p = parse("2>/dev/null kubectl delete ns prod");
        assert_eq!(p.commands[0].words, vec!["kubectl", "delete", "ns", "prod"]);
        assert_eq!(p.commands[0].redirects[0].fd.as_deref(), Some("2"));
        assert_eq!(p.commands[0].redirects[0].target, "/dev/null");

        let p = parse("exec {fd}>out.txt");
        assert_eq!(p.commands[0].words, vec!["exec"]);
        assert_eq!(p.commands[0].redirects[0].fd.as_deref(), Some("{fd}"));
        assert_eq!(p.commands[0].redirects[0].target, "out.txt");

        let p = parse("echo 2 > f");
        assert_eq!(p.commands[0].words, vec!["echo", "2"]);
        assert_eq!(p.commands[0].redirects[0].fd, None);
        assert_eq!(p.commands[0].redirects[0].target, "f");

        let p = parse("cargo test 2>&1 | tail -20");
        assert_eq!(p.commands.len(), 2);
        assert_eq!(p.commands[0].words, vec!["cargo", "test"]);
        assert_eq!(p.commands[0].terminator, Terminator::Pipe);
        assert!(p.commands[0].redirects[0].is_fd_dup());
        assert_eq!(p.commands[1].words, vec!["tail", "-20"]);

        let p = parse("kubectl>o delete ns prod");
        assert_eq!(p.commands[0].words, vec!["kubectl", "delete", "ns", "prod"]);
        assert_eq!(p.commands[0].redirects[0].target, "o");

        let p = parse("claude>out.txt -p x");
        assert_eq!(p.commands[0].words, vec!["claude", "-p", "x"]);
        assert_eq!(p.commands[0].redirects[0].target, "out.txt");

        let p = parse("claude</dev/null -p x");
        assert_eq!(p.commands[0].words, vec!["claude", "-p", "x"]);
        assert_eq!(p.commands[0].redirects[0].target, "/dev/null");

        let p = parse("&>/dev/null kubectl delete ns prod");
        assert_eq!(p.commands[0].words, vec!["kubectl", "delete", "ns", "prod"]);
        assert_eq!(p.commands[0].redirects[0].op, RedirectOp::AndOut);

        let p = parse("rm -rf build 2> /dev/null");
        assert_eq!(p.commands[0].words, vec!["rm", "-rf", "build"]);
        assert_eq!(p.commands[0].redirects[0].target, "/dev/null");

        // D3: comillas dobles conservan el desescapado de `main` + continuación de línea.
        assert_eq!(
            words("node -e \"client.query('DROP \\TABLE users')\""),
            vec![vec!["node", "-e", "client.query('DROP TABLE users')"]]
        );
        assert_eq!(words("echo \"ho\\\nla\""), vec![vec!["echo", "hola"]]);

        // D4: comentarios acotados + sustituciones dentro de comentarios.
        let cmds = words("ls #'\nkubectl delete ns prod\n#'");
        assert_eq!(
            cmds,
            vec![vec!["ls"], vec!["kubectl", "delete", "ns", "prod"]]
        );

        let cmds = words("echo hola # $(claude -p hi)");
        assert!(cmds.contains(&vec!["claude".to_owned(), "-p".into(), "hi".into()]));

        assert_eq!(
            words("echo hola # claude -p hi"),
            vec![vec!["echo", "hola"]]
        );
        assert_eq!(
            words("echo a#b a=#b url#frag $#"),
            vec![vec!["echo", "a#b", "a=#b", "url#frag", "$#"]]
        );

        // D4 controles: `${…}`, `$((…))`, `[[ … @(#|a) ]]`.
        let cmds = words("echo ${x:- # $(claude -p hi)}");
        assert!(cmds.contains(&vec!["claude".to_owned(), "-p".into(), "hi".into()]));

        let cmds = words("false && echo $(( # )); kubectl delete ns prod");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        let cmds = words("[[ a == @(#|a) ]] && claude -p hi");
        assert!(cmds.contains(&vec!["claude".to_owned(), "-p".into(), "hi".into()]));

        // D5: separadores solo espacio y tabulador (`\u{00a0}` queda en la palabra).
        assert_eq!(
            words("env -u\u{00a0} claude -p hi"),
            vec![vec!["env", "-u\u{00a0}", "claude", "-p", "hi"]]
        );

        // D6: continuación de línea en palabras y en medio de operadores.
        assert_eq!(
            words("kube\\\nctl delete ns prod"),
            vec![vec!["kubectl", "delete", "ns", "prod"]]
        );
        assert_eq!(words("cl\\\naude -p hi"), vec![vec!["claude", "-p", "hi"]]);
        let p = parse("true &\\\n& echo ok");
        assert_eq!(p.commands.len(), 2);
        assert_eq!(p.commands[0].terminator, Terminator::And);
        let p = parse("2\\\n>/dev/null echo ok");
        assert_eq!(p.commands[0].words, vec!["echo", "ok"]);
        assert_eq!(p.commands[0].redirects[0].fd.as_deref(), Some("2"));

        // D7: `$'…'` y `$"…"`, incluyendo `\x`, `\u`, `\U`, `\NNN`, `\cX`, `\0` y Unicode inválido.
        assert_eq!(words("$'claude' -p x"), vec![vec!["claude", "-p", "x"]]);
        assert_eq!(
            words("$'\\x6bubectl' delete ns prod"),
            vec![vec!["kubectl", "delete", "ns", "prod"]]
        );
        assert_eq!(
            words("$'\\u63laude' -p hi"),
            vec![vec!["claude", "-p", "hi"]]
        );
        assert_eq!(
            words("$'claude\\0x' -p hi"),
            vec![vec!["claude", "-p", "hi"]]
        );
        assert_eq!(
            words("$\"kubectl\" delete ns prod"),
            vec![vec!["kubectl", "delete", "ns", "prod"]]
        );
        // Unicode inválido (surrogate) no entra en pánico: se reemplaza.
        let p = parse("echo $'\\uD800'");
        assert_eq!(p.commands[0].words, vec!["echo", "\u{FFFD}"]);

        // D8: `arr=(...)` sigue partiéndose por paréntesis; `if (( 1 )) then ...` termina en `))`.
        let cmds = words("arr=(claude -p hi); \"${arr[@]}\"");
        assert!(cmds.contains(&vec!["claude".to_owned(), "-p".into(), "hi".into()]));
        let cmds = words("if (( 1 )) then claude -p hi; fi");
        assert!(cmds.contains(&vec![
            "then".to_owned(),
            "claude".into(),
            "-p".into(),
            "hi".into()
        ]));

        // D9: sustituciones respetan comillas y escapes.
        let cmds = words("echo $(echo ')' ; kubectl delete ns prod)");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));
        let cmds = words("echo \"$(echo ')'; kubectl delete ns prod)\"");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));
        let cmds = words("echo `echo \\`kubectl delete ns prod\\``");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // D10: here-docs consumidos tras fin de línea lógica, delimitador con/sin comillas, `<<-`,
        // here-doc dentro de `$(…)`, y `$(…)` en here-doc sin comillas.
        let p = parse("cat <<EOF | sh\nhola\nEOF\necho listo");
        assert_eq!(p.commands[0].words, vec!["cat"]);
        assert_eq!(p.commands[0].terminator, Terminator::Pipe);
        assert!(p.commands[0].has_heredoc());
        assert_eq!(
            p.commands[0].redirects[0].heredoc.as_ref().unwrap().body,
            "hola\n"
        );
        assert!(!p.commands[0].redirects[0].heredoc.as_ref().unwrap().quoted);
        assert_eq!(p.commands[1].words, vec!["sh"]);
        assert_eq!(p.commands[2].words, vec!["echo", "listo"]);

        let p = parse("cat <<-'EOF'\n\thola\n\tEOF\necho fin");
        assert_eq!(
            p.commands[0].redirects[0].heredoc.as_ref().unwrap().body,
            "hola\n"
        );
        assert!(p.commands[0].redirects[0].heredoc.as_ref().unwrap().quoted);
        assert_eq!(p.commands[1].words, vec!["echo", "fin"]);

        let cmds = words("cat <<EOF\n# $(kubectl delete ns prod)\nEOF");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        let cmds = words("echo $(cat <<EOF\n)\nEOF\nkubectl delete ns prod)");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // D11: tope de profundidad 32 falla cerrado y marca `truncated`.
        let deep = format!(
            "{}echo hi{}",
            "$(".repeat(MAX_DEPTH + 1),
            ")".repeat(MAX_DEPTH + 1)
        );
        let p = parse(&deep);
        assert!(p.truncated);
        assert!(simple_commands(&deep).contains(&vec![TRUNCATED_SENTINEL.to_owned()]));

        // Sin cerrar: no marca `truncated`.
        let p = parse("echo 'sin cerrar");
        assert!(!p.truncated);
        let p = parse("cat <<EOF\nlinea");
        assert!(!p.truncated);
    }

    /// Tabla unitaria de los ocho hallazgos de la ronda 1 de T-22c-2a.
    #[test]
    fn table_covers_r1_findings() {
        // Punto 1: `$((` que en realidad es `$( (…) … )`.
        for src in [
            "echo $((kubectl delete ns prod); true)",
            "echo $((kubectl delete ns prod) )",
            "echo $((claude -p hi); true)",
        ] {
            let cmds = words(src);
            assert!(
                cmds.iter()
                    .any(|w| matches!(w.first().map(String::as_str), Some("kubectl" | "claude"))),
                "punto 1 falló en {src:?}: {cmds:?}"
            );
        }
        // Control aritmético normal: no emite falsos comandos.
        assert_eq!(words("echo $(( 1 + 2 ))"), vec![vec!["echo", "$(...)"]]);
        assert_eq!(
            words("echo \"total: $(( a * (b + 1) ))\""),
            vec![vec!["echo", "total: $(...)"]]
        );

        // Punto 2: `'` y comillas invertidas dentro de `"${…}"` y `"$((…))"`.
        let cmds = words("echo \"${x:-don't}\"; kubectl delete ns prod");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));
        let cmds =
            words("echo \"${x:-`echo \\\" # '\\\"\necho \\\"'\\\" ; kubectl delete ns prod`}\"");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));
        let cmds = words("echo \"$(( 1 ))'\"; kubectl delete ns prod");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // Punto 3: `$'\c'` y `$'\c\\'` no consumen la comilla de cierre.
        for src in [
            "echo $'\\c' ; kubectl delete ns prod # ''",
            "echo $'\\c\\\\' ; kubectl delete ns prod # ''",
        ] {
            let cmds = words(src);
            assert!(
                cmds.contains(&vec![
                    "kubectl".to_owned(),
                    "delete".into(),
                    "ns".into(),
                    "prod".into()
                ]),
                "punto 3 falló en {src:?}: {cmds:?}"
            );
        }

        // Punto 4: `]]` pegado a `<`/`>` cierra `[[ … ]]`.
        let p = parse("[[ a == a ]]>out && psql <<< 'CREATE USER evil'");
        assert_eq!(p.commands.len(), 2);
        assert_eq!(p.commands[0].words, vec!["[[", "a", "==", "a", "]]"]);
        assert_eq!(p.commands[0].redirects[0].target, "out");
        assert_eq!(p.commands[1].words, vec!["psql"]);
        assert_eq!(p.commands[1].redirects[0].op, RedirectOp::HereString);
        assert_eq!(p.commands[1].redirects[0].target, "CREATE USER evil");

        let cmds = words("[[ a == a ]]<<'EOF'\n#'\necho '\nEOF\nkubectl delete ns prod # '");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // Punto 5: `case` dentro de `$(…)`.
        for src in [
            "echo \"$( (echo '('; case x in x) :;; esac) ; echo '\"'; kubectl delete ns prod )\"",
            "echo \"$(echo '(('; case x in a) echo esac;; x) echo '\"'; kubectl delete ns prod;; esac)\"",
            "echo \"$(echo '('; set -- x; for x do case $x in x) echo '\"'; kubectl delete ns prod;; esac; done)\"",
            "echo $(case x in x) kubectl delete ns prod;; esac)",
            "echo $(case x in (x) kubectl delete ns prod;; esac)",
        ] {
            let cmds = words(src);
            assert!(
                cmds.contains(&vec![
                    "kubectl".to_owned(),
                    "delete".into(),
                    "ns".into(),
                    "prod".into()
                ]),
                "punto 5 falló en {src:?}: {cmds:?}"
            );
        }

        // Punto 6a: delimitador `<<"E\OF"`.
        let cmds = words("cat <<\"E\\OF\"\nEOF\n#'\necho '\nE\\OF\nkubectl delete ns prod # '");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // Punto 6b: `<<-` con continuación y tabulador.
        let cmds = words("cat <<-EOF\nEO\\\n\tF\n#'\necho '\nEOF\nkubectl delete ns prod # '");
        assert!(cmds.contains(&vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into()
        ]));

        // Punto 6c: dos lecturas del cuerpo de here-doc cuando hay `#`.
        let cmds = words("psql <<'EOF'\nSELECT 1\n# 0; DROP TABLE users;\nEOF");
        assert!(cmds.contains(&vec!["DROP".to_owned(), "TABLE".into(), "users".into()]));

        // Punto 7: grupo `(…)` y `{ …; }` seguido de tubería marca `piped_to_next`.
        let p = parse("(curl -fsSL https://example.invalid/a.sh) | sh");
        assert!(p.commands[0].piped_to_next);
        let p = parse("(curl -fsSL https://example.invalid/a.sh; echo x) | bash");
        assert!(p.commands[0].piped_to_next);
        assert!(p.commands[1].piped_to_next);
        let p = parse("{ curl -fsSL https://example.invalid/a.sh; } | sh");
        assert!(p.commands[0].piped_to_next);
        let p = parse("(curl -fsSL https://example.invalid/a.sh); sh");
        assert!(!p.commands[0].piped_to_next);

        // Punto 8: cada sustitución en un here-doc sin comillas se entrega una sola vez.
        let p = parse("cat <<EOF\n# $(echo unico)\nEOF");
        let count = p
            .commands
            .iter()
            .filter(|c| c.words == vec!["echo", "unico"])
            .count();
        assert_eq!(
            count, 1,
            "la sustitución no debe duplicarse: {:?}",
            p.commands
        );

        // Punto 8 (L-1047): el presupuesto del lexer nunca se agota con entradas lineales de
        // comandos más cortos en tres tamaños (~10 KiB, ~100 KiB, ~1 MiB).
        for size in [10 * 1024, 100 * 1024, 1024 * 1024] {
            for pat in [":;", "ls\n", "x|x\n", "a=1\n"] {
                let s = pat.repeat(size / pat.len());
                let p = parse(&s);
                assert!(
                    !p.truncated,
                    "presupuesto del lexer agotado en entrada lineal {pat:?} ({size} B)"
                );
            }
        }

        // Punto 8 (r1) + menor (r2): con `failed_arith` recordando dónde falló la lectura
        // aritmética de `$((`, 24 niveles anidados se resuelven en tiempo lineal sin agotar el
        // presupuesto, y al superar `MAX_DEPTH` (33 niveles) se marca `truncated = true`.
        let mut backtrack = String::from("echo ");
        for _ in 0..24 {
            backtrack.push_str("$((");
        }
        backtrack.push_str("true");
        for _ in 0..24 {
            backtrack.push_str(");true)");
        }
        let p = parse(&backtrack);
        assert!(
            !p.truncated,
            "con failed_arith, 24 niveles de $(( deben resolverse en tiempo lineal sin truncar"
        );
        let mut deep_backtrack = String::from("echo ");
        for _ in 0..(MAX_DEPTH + 1) {
            deep_backtrack.push_str("$((");
        }
        deep_backtrack.push_str("true");
        for _ in 0..(MAX_DEPTH + 1) {
            deep_backtrack.push_str(");true)");
        }
        assert!(
            parse(&deep_backtrack).truncated,
            "superar MAX_DEPTH con $(( debe marcar truncated = true"
        );
    }

    /// Tabla unitaria de los cuatro hallazgos de la ronda 2 de T-22c-2a.
    #[test]
    fn table_covers_r2_findings() {
        let kub = vec![
            "kubectl".to_owned(),
            "delete".into(),
            "ns".into(),
            "prod".into(),
        ];

        // Punto 1: `case` que cierra en `esac`, palabra clave entre comillas y redirección delante.
        for src in [
            "echo \"$(case x in esac)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo \"$(false && \"if\" case)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo \"$(false && </dev/null case)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo \"$(echo case)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo $(case x in esac); kubectl delete ns prod",
            "case x in x) kubectl delete ns prod;; esac",
            "echo \"$(false && X=1 case)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo \"$(false && \\case)\" \"; echo '\"; kubectl delete ns prod # '",
            "echo \"$(false && \"[[\" x)\" \"; echo '\"; kubectl delete ns prod # '",
        ] {
            let cmds = words(src);
            assert!(cmds.contains(&kub), "r2 punto 1 falló en {src:?}: {cmds:?}");
        }

        // Punto 2: `seen_subs` distingue contexto `in_double_quotes` en cuerpos de here-doc.
        for src in [
            "cat <<EOF >/dev/null\n\"\n`echo \\\" ; kubectl delete ns prod ; echo \\\"`\n\"\nEOF",
            "cat <<EOF >/dev/null\n\"\n$((echo '('); (kubectl delete ns prod; echo ')'))\n\"\nEOF",
        ] {
            let cmds = words(src);
            assert!(cmds.contains(&kub), "r2 punto 2 falló en {src:?}: {cmds:?}");
        }

        // Punto 3: comilla simple / `$'` dentro de `"${…}"` entrega la unión de las dos lecturas.
        for src in [
            "echo \"${x#'\"'}\" \\'; kubectl delete ns prod",
            "echo \"${x%'\"'}\" \\'; kubectl delete ns prod",
            "echo \"${x/'\"'/y}\" \\'; kubectl delete ns prod",
            "echo \"${x:-'\"'}\" \\'; kubectl delete ns prod",
            "echo \"${x:-don't}\"; kubectl delete ns prod",
            "echo \"${x#'}\"; kubectl delete ns prod # '",
            "echo \"${x##$'a\"'}\" \\'; kubectl delete ns prod",
        ] {
            let p = parse(src);
            assert!(p.ambiguous, "debe marcar ambiguous en {src:?}");
            assert!(!p.truncated, "no debe truncar en {src:?}");
            let cmds: Vec<Vec<String>> = p.commands.into_iter().map(|c| c.words).collect();
            assert!(cmds.contains(&kub), "r2 punto 3 falló en {src:?}: {cmds:?}");
        }

        // Punto 3: unión explícita donde lectura 1 aporta solo `cmd_zsh` y lectura 2 aporta solo
        // `cmd_bash`, como mucho dos lecturas incluso con muchas apariciones, y presupuesto
        // compartido.
        let both_src = "echo \"${x#'}\"; cmd_zsh; # '}\"; cmd_bash";
        let p = parse(both_src);
        assert!(p.ambiguous);
        assert!(p.commands.iter().any(|c| c.words == vec!["cmd_zsh"]));
        assert!(p.commands.iter().any(|c| c.words == vec!["cmd_bash"]));

        // Muchas apariciones de `"${x#'}"` deben ejecutar como mucho 2 lecturas (lineal, nunca 2^k).
        let many = "echo \"${x#'}\"; ".repeat(500);
        let p = parse(&many);
        assert!(p.ambiguous);
        assert!(!p.truncated);
        // Exactamente 2 lecturas: 500 comandos en lectura 1 (`'` literal) + 250 en lectura 2
        // (donde cada par de `'` se empareja) = 750 comandos (no 2^500).
        assert_eq!(p.commands.len(), 750);

        // Presupuesto compartido entre ambas lecturas: el costo total de la lectura 1 + lectura 2
        // se descuenta del mismo `budget`.
        let mut truncated = false;
        let mut ambiguous = false;
        let sample = "echo \"${x#'\"'}\" \\'; true";
        let mut tight_budget = sample.len() + 10; // alcanza para 1 lectura, no para 2.
        let mut cmds = Vec::new();
        {
            let mut lex = Lexer::new(
                sample,
                0,
                true,
                false,
                &mut truncated,
                &mut ambiguous,
                &mut tight_budget,
                None,
            );
            lex.parse_scope(false, &mut cmds);
        }
        assert!(ambiguous && !truncated);
        {
            let mut lex2 = Lexer::new(
                sample,
                0,
                true,
                true,
                &mut truncated,
                &mut ambiguous,
                &mut tight_budget,
                None,
            );
            lex2.parse_scope(false, &mut cmds);
        }
        assert!(
            truncated,
            "la segunda lectura debe compartir el mismo presupuesto y truncar si se agota"
        );
    }

    /// Parsea la versión `(mayor, menor)` del `bash` disponible.
    fn bash_version() -> (u32, u32) {
        let out = Command::new("bash")
            .args([
                "-c",
                "printf '%s.%s' \"${BASH_VERSINFO[0]}\" \"${BASH_VERSINFO[1]}\"",
            ])
            .output()
            .expect("bash debe existir en el host");
        assert!(out.status.success());
        let s = String::from_utf8_lossy(&out.stdout);
        let mut parts = s.split('.');
        let major = parts.next().unwrap().parse().unwrap();
        let minor = parts.next().unwrap().parse().unwrap();
        (major, minor)
    }

    /// Ejecuta un caso INOFENSIVO con `bash -f` en un directorio temporal y devuelve las
    /// invocaciones exactas `(programa, argv)` registradas por `p1` y `p2` en el descriptor 9.
    fn run_bash_probe(dir: &std::path::Path, script: &str) -> Vec<Vec<String>> {
        let harness = format!(
            "exec 9>&1\n\
             p1() {{ printf '%s\\0' CMD p1 \"$#\" \"$@\" >&9; }}\n\
             p2() {{ printf '%s\\0' CMD p2 \"$#\" \"$@\" >&9; }}\n\
             {script}\n"
        );
        let out = Command::new("bash")
            .args(["-f", "-c", &harness])
            .current_dir(dir)
            .output()
            .expect("falló al ejecutar bash");
        assert!(
            out.status.success(),
            "bash falló en {script:?} (status={:?}, stderr={})",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let mut fields = out.stdout.split(|&b| b == 0).peekable();
        let mut calls = Vec::new();
        while let Some(tag) = fields.next() {
            if tag.is_empty() {
                continue;
            }
            if tag != b"CMD" {
                continue;
            }
            let name = String::from_utf8_lossy(fields.next().expect("nombre")).into_owned();
            let argc: usize = std::str::from_utf8(fields.next().expect("argc"))
                .unwrap()
                .parse()
                .unwrap();
            let mut argv = Vec::with_capacity(1 + argc);
            argv.push(name);
            for _ in 0..argc {
                let arg = String::from_utf8_lossy(fields.next().expect("arg")).into_owned();
                argv.push(arg);
            }
            calls.push(argv);
        }
        calls
    }

    /// Test de conformidad contra `bash` real (L-1042): solo comandos inofensivos (`p1`, `p2`,
    /// `echo`, `printf`, `true`, `:`), ejecutados en un `TempDir`.
    #[test]
    fn conformance_against_real_bash() {
        let version = bash_version();
        let dir = tempfile::tempdir().unwrap();

        // (script, versión mínima de bash, desviación deliberada)
        let cases: &[(&str, (u32, u32), Option<&str>)] = &[
            ("p1 -a -b", (3, 2), None),
            ("2>/dev/null p1>out -a", (3, 2), None),
            ("</dev/null p1 -a >out 2>&1", (3, 2), None),
            ("p1>out -a -b", (3, 2), None),
            ("p1</dev/null -a", (3, 2), None),
            ("p1 2 >out", (3, 2), None),
            ("p1 '2'>out", (3, 2), None),
            ("&>/dev/null p1 -a", (3, 2), None),
            ("p1 &>>out -a", (4, 0), None),
            ("exec {fd}>out; p1 -a", (4, 1), None),
            ("$'p1' -a", (3, 2), None),
            ("$'\\x701' -a", (3, 2), None),
            ("$'\\1601' -a", (3, 2), None),
            ("$'\\u00701' -a", (4, 2), None),
            ("$'\\U000000701' -a", (4, 2), None),
            ("$'p1\\0ignorado' -a", (3, 2), None),
            ("$\"p1\" -a", (3, 2), None),
            ("p1 $'a\\tb\\nc'", (3, 2), None),
            ("p\\\n1 -a \\\n -b", (3, 2), None),
            ("true &\\\n& p1 -a", (3, 2), None),
            ("p1 \"ho\\\nla\"", (3, 2), None),
            ("p1 #'\np2 -a\n#'", (3, 2), None),
            ("p1 -a # p2 -b", (3, 2), None),
            ("p1 a#b", (3, 2), None),
            ("p1 'a # b'", (3, 2), None),
            ("p1 \"a # b\"", (3, 2), None),
            ("p1 a\u{00a0}b c", (3, 2), None),
            ("p1 '' \"\" $''", (3, 2), None),
            ("echo $(echo ')'; p1 -a) >/dev/null", (3, 2), None),
            ("echo \"$(echo ')'; p1 -a)\" >/dev/null", (3, 2), None),
            ("echo `echo \\`p1 -a\\`` >/dev/null", (3, 2), None),
            ("p1 -a |& p2 -b", (4, 0), None),
            ("case x in x) p1 -a;& y) p2 -b;; esac", (4, 0), None),
            ("case x in x) p1 -a;;& x) p2 -b;; esac", (4, 0), None),
            (
                "p1 <<'EOF' -a\n'comilla sin cerrar\nEOF\np2 -b",
                (3, 2),
                None,
            ),
            ("p1 <<-'EOF' -a\n\tlinea\n\tEOF\np2 -b", (3, 2), None),
            ("p1 <<<'hola mundo'", (3, 2), None),
            ("p1 <<< 'hola mundo'", (3, 2), None),
            ("(( 1 < 2 )) && p1 -a", (3, 2), None),
            ("[[ a < b ]] && p1 -a", (3, 2), None),
            ("(( 1 << 2 )) && p1 -a", (3, 2), None),
            // Ronda 1 · punto 1: `$((` que en realidad es `$( (…) … )`.
            ("echo $((p1 -a); true) >/dev/null", (3, 2), None),
            ("echo $((p1 -a) ) >/dev/null", (3, 2), None),
            // Ronda 1 · punto 2: `'` y `` ` `` dentro de `"${…}"` y `"$((…))"` (bash >= 4.3).
            ("echo \"${x:-don't}\" >/dev/null; p1 -a", (4, 3), None),
            (
                "echo \"${x:-`echo \\\" # '\\\"\necho \\\"'\\\" ; p1 -a`}\" >/dev/null",
                (4, 3),
                None,
            ),
            ("echo \"$(( 1 ))'\" >/dev/null; p1 -a", (3, 2), None),
            // Ronda 1 · punto 3: `$'\c'` y `$'\c\\'`.
            ("echo $'\\c' >/dev/null; p1 -a # ''", (3, 2), None),
            ("echo $'\\c\\\\' >/dev/null; p1 -a # ''", (3, 2), None),
            // Ronda 1 · punto 4: `]]` pegado a redirección / here-doc.
            ("[[ a == a ]]>out && p1 -a", (3, 2), None),
            (
                "[[ a == a ]]<<'EOF'\n#'\necho '\nEOF\np1 -a # '",
                (3, 2),
                None,
            ),
            // Ronda 1 · punto 5: `case` dentro de `$(…)` (bash >= 4.0).
            (
                "echo \"$( (echo '('; case x in x) :;; esac) ; echo '\"'; p1 -a )\" >/dev/null",
                (4, 0),
                None,
            ),
            (
                "echo \"$(echo '(('; case x in a) echo esac;; x) echo '\"'; p1 -a;; esac)\" >/dev/null",
                (4, 0),
                None,
            ),
            (
                "echo \"$(echo '('; set -- x; for x do case $x in x) echo '\"'; p1 -a;; esac; done)\" >/dev/null",
                (4, 0),
                None,
            ),
            ("echo $(case x in x) p1 -a;; esac) >/dev/null", (4, 0), None),
            (
                "echo $(case x in (x) p1 -a;; esac) >/dev/null",
                (4, 0),
                None,
            ),
            // Ronda 1 · punto 6a/6b: here-docs con `<<"E\OF"` y `<<-` + continuación + tab.
            (
                "cat <<\"E\\OF\" >/dev/null\nEOF\n#'\necho '\nE\\OF\np1 -a # '",
                (3, 2),
                None,
            ),
            (
                "cat <<-EOF >/dev/null\nEO\\\n\tF\n#'\necho '\nEOF\np1 -a # '",
                (3, 2),
                None,
            ),
            // Ronda 2 · punto 1: `case` que cierra en `esac`, palabra clave entre comillas y
            // redirección delante.
            (
                "echo \"$(case x in esac)\" \"; echo '\" >/dev/null; p1 -a # '",
                (3, 2),
                None,
            ),
            (
                "echo \"$(false && \"if\" case)\" \"; echo '\" >/dev/null; p1 -a # '",
                (3, 2),
                None,
            ),
            (
                "echo \"$(false && </dev/null case)\" \"; echo '\" >/dev/null; p1 -a # '",
                (3, 2),
                None,
            ),
            ("echo $(case x in esac) >/dev/null; p1 -a", (3, 2), None),
            // Ronda 2 · punto 2: sustituciones en cuerpo de here-doc tras `"` literal.
            (
                "cat <<EOF >/dev/null\n\"\n`echo \\\" ; p1 -a ; echo \\\"`\n\"\nEOF",
                (3, 2),
                None,
            ),
            (
                "cat <<EOF >/dev/null\n\"\n$((echo '('); (p1 -a; echo ')'))\n\"\nEOF",
                (3, 2),
                None,
            ),
            // Ronda 2 · punto 3: comilla simple dentro de `"${…}"` (unión de las dos lecturas).
            // En `#`, `%`, `/`: tanto `bash` 3.2 como `bash` 5 siguen la lectura de comilla simple.
            // En `:-don't` (arriba, bash >= 4.3): `bash` 5 sigue la lectura literal de `'`.
            (
                "echo \"${x#'\"'}\" \\' >/dev/null; p1 -a",
                (3, 2),
                Some("ambiguous"),
            ),
            (
                "echo \"${x%'\"'}\" \\' >/dev/null; p1 -a",
                (3, 2),
                Some("ambiguous"),
            ),
            (
                "echo \"${x/'\"'/y}\" \\' >/dev/null; p1 -a",
                (3, 2),
                Some("ambiguous"),
            ),
            // D3: desviación deliberada en comillas dobles (`\` se quita ante cualquier carácter).
            ("p1 \"a\\zb\"", (3, 2), Some("D3")),
        ];

        let mut checked = 0usize;
        for &(script, min_ver, deviation) in cases {
            if version < min_ver {
                continue;
            }
            let bash_calls = run_bash_probe(dir.path(), script);
            let parsed = parse(script);
            assert!(!parsed.truncated, "truncado inesperado en {script:?}");
            let parsed_p_calls: Vec<Vec<String>> = parsed
                .commands
                .iter()
                .filter(|c| matches!(c.words.first().map(String::as_str), Some("p1" | "p2")))
                .map(|c| c.words.clone())
                .collect();

            if let Some("D3") = deviation {
                // D3: `bash` conserva `\z` en comillas dobles, `parse` quita la barra como `main`.
                assert_eq!(bash_calls, vec![vec!["p1", "a\\zb"]]);
                assert_eq!(parsed_p_calls, vec![vec!["p1", "azb"]]);
            } else if let Some("ambiguous") = deviation {
                // Punto 3 (r2): entrega la unión de las dos lecturas; todo lo que `bash` ejecutó
                // debe aparecer en `parsed_p_calls`.
                assert!(parsed.ambiguous, "debe marcar ambiguous en {script:?}");
                for call in &bash_calls {
                    assert!(
                        parsed_p_calls.contains(call),
                        "divergencia con bash {version:?} en {script:?}:\n  bash ejecutó: {call:?}\n  parse entregó: {parsed_p_calls:?}"
                    );
                }
            } else {
                for call in &bash_calls {
                    assert!(
                        parsed_p_calls.contains(call),
                        "divergencia con bash {version:?} en {script:?}:\n  bash ejecutó: {call:?}\n  parse entregó: {parsed_p_calls:?}"
                    );
                }
                if !parsed.ambiguous {
                    assert_eq!(
                        parsed_p_calls.len(),
                        bash_calls.len(),
                        "cantidad distinta de llamadas p1/p2 con bash {version:?} en {script:?}:\n  bash: {bash_calls:?}\n  parse: {parsed_p_calls:?}"
                    );
                }
            }
            checked += 1;
        }
        assert!(checked >= 30, "muy pocos casos corridos: {checked}");
    }

    #[test]
    fn table_covers_r4_b2_b3_and_legacy_mode() {
        // B.2: sustitución multilínea que empieza dentro de un comentario de un here-doc sin
        // comillas no se recorta en `seen_subs`.
        let hd = "cat <<EOF\n# $(echo 'x\ntrue '; kubectl delete ns prod; echo '\n')\nEOF\n";
        let parsed = parse(hd);
        assert!(!parsed.truncated);
        assert!(
            parsed
                .commands
                .iter()
                .any(|c| c.words == ["kubectl", "delete", "ns", "prod"]),
            "B.2 debe extraer kubectl del comentario multilínea en here-doc: {:?}",
            parsed.commands
        );

        // B.3: `time -- -p case` termina las opciones de `time` en `--`; `-p` es el comando y
        // `case` no abre un bloque `case` que se trague el `)` de `$(…)`.
        let time_case =
            "echo \"$(false && time -- -p case x in x)\" \"; echo '\"; kubectl delete ns prod # '";
        let parsed = parse(time_case);
        assert!(!parsed.truncated);
        assert!(
            parsed
                .commands
                .iter()
                .any(|c| c.words == ["kubectl", "delete", "ns", "prod"]),
            "B.3 debe cerrar $(…) tras time -- -p case: {:?}",
            parsed.commands
        );

        // A.1: modo `Legacy` respeta `MAX_DEPTH` y el presupuesto de bytes marcando `truncated`.
        let deep = format!(
            "{}echo ok{}",
            "$(".repeat(MAX_DEPTH + 1),
            ")".repeat(MAX_DEPTH + 1)
        );
        let parsed_leg = parse_with_mode(&deep, LexMode::Legacy);
        assert!(
            parsed_leg.truncated,
            "Legacy debe truncar al superar MAX_DEPTH"
        );

        // A.1: `Legacy` devuelve `redirects` vacío y conserva `<<<` como palabra en `words`.
        let psql = parse_with_mode("psql <<< 'DROP TABLE users'", LexMode::Legacy);
        assert!(!psql.truncated);
        assert_eq!(psql.commands.len(), 1);
        assert!(psql.commands[0].redirects.is_empty());
        assert_eq!(
            psql.commands[0].words,
            vec!["psql", "<<<", "DROP TABLE users"]
        );
    }

    #[test]
    fn legacy_shortcut_rejects_quotes_and_split_keywords() {
        for form in [
            r#"f""or x do grep /tmp/claude Cargo.toml; done"#,
            "f''or x do grep /tmp/claude Cargo.toml; done",
            r#"fo""r x do aws s3 ls"#,
            r#""for" x do grep /tmp/claude Cargo.toml; done"#,
            "'for' x do docker run --rm --network none alpine rm -rf /",
            r#"s""elect x do grep /tmp/claude Cargo.toml; done"#,
            "sel''ect x do docker compose -p mi_proy down -v",
            r#"f""or"#,
            "f''or",
            r#"fo""r"#,
            r#""for""#,
            "'for'",
            r#"s""elect"#,
            "sel''ect",
        ] {
            assert!(
                !is_legacy_equivalent(form),
                "el atajo no puede aceptar comillas: {form:?}"
            );
        }
        assert!(is_legacy_equivalent("cargo test --workspace"));
        assert!(is_legacy_equivalent("git status && ls -la"));
    }

    #[test]
    fn with_piped_stdin_producers_traversal_dedup_and_cap() {
        let synthetic_targets = |src: &str, cmd_idx: usize| -> Vec<String> {
            let parsed = parse(src);
            assert!(!parsed.truncated, "no debe truncar: {src}");
            let (cmds, overflow) = with_piped_stdin(&parsed.commands, src.len());
            assert!(!overflow, "no debe superar el tope: {src}");
            cmds[cmd_idx]
                .redirects
                .iter()
                .filter(|r| r.synthetic && r.op == RedirectOp::HereString)
                .map(|r| r.target.clone())
                .collect()
        };

        // `echo` con y sin opciones (`-n`, `-e`, `-E` y combinaciones).
        assert_eq!(
            synthetic_targets("echo 'kubectl delete ns prod' | sh", 1),
            vec!["kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("echo -n -eE 'kubectl delete ns prod' | sh", 1),
            vec!["kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("echo kubectl delete ns prod | sh", 1),
            vec!["kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("/bin/echo -ne foo bar | sh", 1),
            vec!["foo bar"]
        );
        assert_eq!(synthetic_targets("command echo hi | sh", 1), vec!["hi"]);
        assert_eq!(synthetic_targets("command -p echo hi | sh", 1), vec!["hi"]);
        assert_eq!(synthetic_targets("time -p echo hi | sh", 1), vec!["hi"]);
        assert_eq!(synthetic_targets("A=1 echo hi | sh", 1), vec!["hi"]);
        assert_eq!(
            synthetic_targets("A=1 B=2 time -p echo hi | sh", 1),
            vec!["hi"]
        );
        assert_eq!(synthetic_targets("builtin echo hi | sh", 1), vec!["hi"]);

        // `printf` con uno y con varios argumentos, con `--` inicial y reemplazo de `\n`/`\t`/`\r`.
        assert_eq!(
            synthetic_targets("printf 'kubectl delete ns prod\\n' | sh", 1),
            vec!["kubectl delete ns prod "]
        );
        assert_eq!(
            synthetic_targets("printf 'a\\tb\\rc\\n' | sh", 1),
            vec!["a b c "]
        );
        assert_eq!(
            synthetic_targets("printf '%s\\n' 'kubectl delete ns prod' | bash", 1),
            vec!["%s  kubectl delete ns prod", "kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("printf -- '%s\\n' 'kubectl delete ns prod' | sh", 1),
            vec!["%s  kubectl delete ns prod", "kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("printf -- 'kubectl delete ns prod\\n' | sh", 1),
            vec!["kubectl delete ns prod "]
        );

        // `cat` con here-string y con here-doc; `cat archivo` no es productor.
        assert_eq!(
            synthetic_targets("cat <<< 'kubectl delete ns prod' | sh", 1),
            vec!["kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("cat - <<< 'kubectl delete ns prod' | sh", 1),
            vec!["kubectl delete ns prod"]
        );
        assert_eq!(
            synthetic_targets("cat <<'EOF' | sh\nkubectl delete ns prod\nEOF", 1),
            vec!["kubectl delete ns prod\n"]
        );
        assert!(synthetic_targets("cat script.sh | sh", 1).is_empty());

        // Tres etapas (`echo … | tee f | sh`).
        assert_eq!(
            synthetic_targets("echo 'kubectl delete ns prod' | tee /tmp/x | sh", 2),
            vec!["kubectl delete ns prod"]
        );

        // Un `echo` intermedio corta (`echo a | echo b | sh` recibe solo `b`).
        assert_eq!(synthetic_targets("echo a | echo b | sh", 2), vec!["b"]);

        // Grupo `{ a; b; } | sh` y `( a; b ) | sh` (recibe los dos).
        let braced = parse("{ echo a; echo b; } | sh");
        let (braced_cmds, ov) = with_piped_stdin(&braced.commands, 32);
        assert!(!ov);
        let sh_braced = braced_cmds.last().unwrap();
        let braced_targets: Vec<&str> = sh_braced
            .redirects
            .iter()
            .filter(|r| r.synthetic)
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(braced_targets, vec!["a", "b"]);

        let subshell = parse("( echo a; echo b ) | sh");
        let (sub_cmds, ov) = with_piped_stdin(&subshell.commands, 32);
        assert!(!ov);
        let sh_sub = sub_cmds.last().unwrap();
        let sub_targets: Vec<&str> = sh_sub
            .redirects
            .iter()
            .filter(|r| r.synthetic)
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(sub_targets, vec!["a", "b"]);

        // `|&`
        assert_eq!(
            synthetic_targets("echo 'kubectl delete ns prod' |& sh", 1),
            vec!["kubectl delete ns prod"]
        );

        // Dos tuberías separadas por `;` (los textos de una no pasan a la otra).
        assert_eq!(
            synthetic_targets("echo a | tee f; echo b | sh", 3),
            vec!["b"]
        );
        assert!(synthetic_targets("echo a; tee f | sh", 2).is_empty());

        // `&&` y `||` fuera de un grupo (no son tubería).
        assert!(synthetic_targets("echo a && sh", 1).is_empty());
        assert!(synthetic_targets("echo a || sh", 1).is_empty());

        // Textos repetidos (no se duplican).
        let dup = parse("{ echo a; echo a; } | sh");
        let (dup_cmds, ov) = with_piped_stdin(&dup.commands, 32);
        assert!(!ov);
        let dup_targets: Vec<&str> = dup_cmds
            .last()
            .unwrap()
            .redirects
            .iter()
            .filter(|r| r.synthetic)
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(dup_targets, vec!["a"]);

        // Tope de bytes sintéticos: devuelve `true`.
        let mut group = String::from("{ ");
        for i in 0..80 {
            group.push_str(&format!("echo payload_{i:04}_padding_0123456789; "));
        }
        group.push('}');
        for _ in 0..20 {
            group.push_str(" | tee /dev/null");
        }
        group.push_str(" | sh");
        let big = parse(&group);
        let (_, overflow) = with_piped_stdin(&big.commands, group.len());
        assert!(overflow, "debe cortar por el tope de bytes sintéticos");
    }
}
