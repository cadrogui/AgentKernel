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
//! - tope compartido de profundidad `MAX_DEPTH = 32` que corta en el acto y marca `truncated = true`
//!   para que los tres motores fallen cerrado.

/// Tope compartido de profundidad para toda anidación del lexer (D11).
pub(crate) const MAX_DEPTH: usize = 32;

/// Centinela agregado por [`simple_commands`] cuando `parse` alcanza [`MAX_DEPTH`], para que
/// cualquier llamador de la interfaz heredada falle cerrado en los tres motores (D11).
pub(crate) const TRUNCATED_SENTINEL: &str = "__ak_shell_truncated__";

/// Resultado de analizar un comando de shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub(crate) commands: Vec<SimpleCommand>,
    pub(crate) truncated: bool,
}

/// Un comando simple: su `argv` sin redirecciones, sus redirecciones aparte y el operador con
/// que termina.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SimpleCommand {
    pub(crate) words: Vec<String>,
    pub(crate) redirects: Vec<Redirect>,
    pub(crate) terminator: Terminator,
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

/// Analiza `src` en comandos simples con redirecciones separadas y terminador (D1).
pub(crate) fn parse(src: &str) -> Parsed {
    let mut commands = Vec::new();
    let mut truncated = false;
    let mut lex = Lexer::new(src, 0, &mut truncated);
    lex.parse_scope(false, &mut commands);
    Parsed {
        commands,
        truncated,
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

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    truncated: &'a mut bool,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str, depth: usize, truncated: &'a mut bool) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth,
            truncated,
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
        self.pos = self.skip_continuations_at(self.pos);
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

    /// Analiza un ámbito (el texto entero o el interior de `$(…)`, `<(…)`, `>(…)`).
    /// Devuelve `true` si cerró con `)` cuando `stop_on_rparen` está activo.
    fn parse_scope(&mut self, stop_on_rparen: bool, out: &mut Vec<SimpleCommand>) -> bool {
        if *self.truncated {
            return false;
        }
        let mut scope_cmds: Vec<SimpleCommand> = Vec::new();
        let mut deferred_cmds: Vec<SimpleCommand> = Vec::new();
        let mut words: Vec<String> = Vec::new();
        let mut redirects: Vec<Redirect> = Vec::new();
        let mut pending_heredocs: Vec<PendingHereDoc> = Vec::new();
        let mut word = String::new();
        let mut in_word = false;
        let mut word_quoted = false;
        let mut in_double_bracket = false;
        let mut extglob_depth: usize = 0;
        let mut paren_nesting: usize = 0;
        let mut case_depth: usize = 0;
        let mut closed_rparen = false;

        let flush_word = |word: &mut String,
                          in_word: &mut bool,
                          word_quoted: &mut bool,
                          words: &mut Vec<String>,
                          in_double_bracket: &mut bool,
                          case_depth: &mut usize| {
            if *in_word {
                let w = std::mem::take(word);
                let quoted = *word_quoted;
                *in_word = false;
                *word_quoted = false;
                if !quoted {
                    let at_cmd_pos = words.iter().all(|prev| {
                        matches!(
                            prev.as_str(),
                            "if" | "elif" | "while" | "until" | "then" | "do" | "else" | "!" | "{"
                        )
                    });
                    if w == "[[" && at_cmd_pos {
                        *in_double_bracket = true;
                    } else if w == "]]" && *in_double_bracket {
                        *in_double_bracket = false;
                    } else if w == "case" && at_cmd_pos {
                        *case_depth += 1;
                    } else if w == "esac" && *case_depth > 0 {
                        *case_depth -= 1;
                    }
                }
                words.push(w);
            }
        };

        let flush_cmd = |term: Terminator,
                         words: &mut Vec<String>,
                         redirects: &mut Vec<Redirect>,
                         scope_cmds: &mut Vec<SimpleCommand>,
                         pending_heredocs: &mut Vec<PendingHereDoc>| {
            if !words.is_empty() || !redirects.is_empty() {
                let idx = scope_cmds.len();
                scope_cmds.push(SimpleCommand {
                    words: std::mem::take(words),
                    redirects: std::mem::take(redirects),
                    terminator: term,
                });
                for ph in pending_heredocs.iter_mut() {
                    if ph.cmd_idx.is_none() {
                        ph.cmd_idx = Some(idx);
                    }
                }
            }
        };

        while !*self.truncated {
            self.skip_continuations();
            if self.pos >= self.bytes.len() {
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
                        &mut in_double_bracket,
                        &mut case_depth,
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
                        &mut in_double_bracket,
                        &mut case_depth,
                    );
                    flush_cmd(
                        Terminator::Newline,
                        &mut words,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                    );
                    in_double_bracket = false;
                    extglob_depth = 0;
                    self.pos += 1;
                    if !pending_heredocs.is_empty() {
                        self.consume_heredocs(
                            &mut pending_heredocs,
                            &mut scope_cmds,
                            &mut deferred_cmds,
                        );
                    }
                }
                // D4: comentario `#` solo al inicio de una palabra nueva y fuera de extglob.
                b'#' if !in_word && extglob_depth == 0 => {
                    let start = self.pos + 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    let comment = &self.src[start..self.pos];
                    self.scan_raw_substitutions(comment, &mut deferred_cmds);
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
                    self.read_dollar(&mut word, &mut word_quoted, &mut deferred_cmds);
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
                        &mut in_double_bracket,
                        &mut case_depth,
                    );
                    let term = self.read_semi_op();
                    in_double_bracket = false;
                    flush_cmd(
                        term,
                        &mut words,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                    );
                }
                // `|` y `|&` y `||`.
                b'|' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut in_double_bracket,
                        &mut case_depth,
                    );
                    let term = self.read_pipe_op();
                    flush_cmd(
                        term,
                        &mut words,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                    );
                }
                // `&`, `&&`, `&>`, `&>>`.
                b'&' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut in_double_bracket,
                        &mut case_depth,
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
                            &mut redirects,
                            &mut scope_cmds,
                            &mut pending_heredocs,
                        );
                    }
                }
                // `(` y `((…))`.
                b'(' => {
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
                                    &mut redirects,
                                    &mut scope_cmds,
                                    &mut pending_heredocs,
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
                        &mut in_double_bracket,
                        &mut case_depth,
                    );
                    if is_extglob {
                        extglob_depth += 1;
                    }
                    if stop_on_rparen {
                        paren_nesting += 1;
                    }
                    self.pos += 1;
                    flush_cmd(
                        Terminator::LParen,
                        &mut words,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                    );
                }
                // `)`.
                b')' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut word_quoted,
                        &mut words,
                        &mut in_double_bracket,
                        &mut case_depth,
                    );
                    extglob_depth = extglob_depth.saturating_sub(1);
                    if stop_on_rparen && paren_nesting == 0 && case_depth == 0 {
                        flush_cmd(
                            Terminator::End,
                            &mut words,
                            &mut redirects,
                            &mut scope_cmds,
                            &mut pending_heredocs,
                        );
                        self.pos += 1;
                        closed_rparen = true;
                        break;
                    }
                    if stop_on_rparen && paren_nesting > 0 {
                        paren_nesting -= 1;
                    }
                    self.pos += 1;
                    flush_cmd(
                        Terminator::RParen,
                        &mut words,
                        &mut redirects,
                        &mut scope_cmds,
                        &mut pending_heredocs,
                    );
                }
                // `<` y `>`: sustituciones de proceso `<(…)` / `>(…)`, o redirecciones (salvo en `[[ … ]]`).
                b'<' | b'>' => {
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'(') && !in_double_bracket {
                        in_word = true;
                        self.pos = next + 1;
                        self.read_cmd_sub(&mut word, &mut deferred_cmds);
                        continue;
                    }
                    if in_double_bracket {
                        in_word = true;
                        word.push(b as char);
                        self.pos += 1;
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
                            &mut in_double_bracket,
                            &mut case_depth,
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
                &mut in_double_bracket,
                &mut case_depth,
            );
            flush_cmd(
                Terminator::End,
                &mut words,
                &mut redirects,
                &mut scope_cmds,
                &mut pending_heredocs,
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
            });
        }
    }

    /// Lee una única palabra (destino de una redirección) con todas las reglas de palabras.
    fn read_single_word(&mut self, deferred_cmds: &mut Vec<SimpleCommand>) -> String {
        let mut word = String::new();
        let mut word_quoted = false;
        while !*self.truncated {
            self.skip_continuations();
            if self.pos >= self.bytes.len() {
                break;
            }
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' => break,
                b'<' | b'>' => {
                    let next = self.skip_continuations_at(self.pos + 1);
                    if self.bytes.get(next) == Some(&b'(') {
                        self.pos = next + 1;
                        self.read_cmd_sub(&mut word, deferred_cmds);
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
                    self.read_dollar(&mut word, &mut word_quoted, deferred_cmds);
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
    fn read_heredoc_delimiter(&mut self) -> (String, bool) {
        let mut delim = String::new();
        let mut quoted = false;
        while self.pos < self.bytes.len() {
            self.skip_continuations();
            if self.pos >= self.bytes.len() {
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
                    self.pos += 1;
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'"' {
                            self.pos += 1;
                            break;
                        }
                        if c == b'\\' {
                            if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                                self.pos += 2;
                                continue;
                            }
                            self.pos += 1;
                            if let Some(ch) = self.bump_char() {
                                delim.push(ch);
                            }
                            continue;
                        }
                        if let Some(ch) = self.bump_char() {
                            delim.push(ch);
                        }
                    }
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
                        self.pos = next + 1;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                            if self.bytes[self.pos] == b'\\' {
                                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                                    self.pos += 2;
                                    continue;
                                }
                                self.pos += 1;
                            }
                            if let Some(ch) = self.bump_char() {
                                delim.push(ch);
                            }
                        }
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'"' {
                            self.pos += 1;
                        }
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

    fn read_single_quoted(&mut self, word: &mut String) {
        self.pos += 1; // salta `'` de apertura
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\'' {
            self.pos += 1;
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
                    let next = self.skip_continuations_at(self.pos + 1);
                    match self.bytes.get(next) {
                        Some(&b'(') => {
                            let next2 = self.skip_continuations_at(next + 1);
                            if self.bytes.get(next2) == Some(&b'(') {
                                self.pos = next2 + 1;
                                self.read_arith_expansion(word, deferred_cmds);
                            } else {
                                self.pos = next + 1;
                                self.read_cmd_sub(word, deferred_cmds);
                            }
                        }
                        Some(&b'{') => {
                            self.pos = next + 1;
                            self.read_param_expansion(word, deferred_cmds);
                        }
                        _ => {
                            word.push('$');
                            self.pos += 1;
                        }
                    }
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

    fn read_dollar(
        &mut self,
        word: &mut String,
        word_quoted: &mut bool,
        deferred_cmds: &mut Vec<SimpleCommand>,
    ) {
        let next = self.skip_continuations_at(self.pos + 1);
        match self.bytes.get(next) {
            Some(&b'\'') => {
                *word_quoted = true;
                self.pos = next;
                self.read_ansi_c_quoted(word);
            }
            Some(&b'"') => {
                *word_quoted = true;
                self.pos = next;
                self.read_double_quoted(word, deferred_cmds);
            }
            Some(&b'(') => {
                let next2 = self.skip_continuations_at(next + 1);
                if self.bytes.get(next2) == Some(&b'(') {
                    self.pos = next2 + 1;
                    self.read_arith_expansion(word, deferred_cmds);
                } else {
                    self.pos = next + 1;
                    self.read_cmd_sub(word, deferred_cmds);
                }
            }
            Some(&b'{') => {
                self.pos = next + 1;
                self.read_param_expansion(word, deferred_cmds);
            }
            _ => {
                word.push('$');
                self.pos += 1;
            }
        }
    }

    /// `$'…'` (D7): secuencias ANSI-C, corte en `\0` y reemplazo de Unicode inválido.
    fn read_ansi_c_quoted(&mut self, word: &mut String) {
        self.pos += 1; // salta `'` de apertura
        let mut raw: Vec<u8> = Vec::new();
        let mut hit_nul = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\'' {
                self.pos += 1;
                break;
            }
            if b != b'\\' {
                if !hit_nul {
                    raw.push(b);
                }
                self.pos += 1;
                continue;
            }
            // Secuencia de escape `\`
            self.pos += 1;
            if self.pos >= self.bytes.len() {
                if !hit_nul {
                    raw.push(b'\\');
                }
                break;
            }
            let esc = self.bytes[self.pos];
            if hit_nul {
                // Tras `\0`, seguir respetando `\'` y `\\` hasta la comilla de cierre.
                if let Some(ch) = self.bump_char() {
                    let _ = ch;
                }
                continue;
            }
            match esc {
                b'\\' => {
                    raw.push(b'\\');
                    self.pos += 1;
                }
                b'\'' => {
                    raw.push(b'\'');
                    self.pos += 1;
                }
                b'"' => {
                    raw.push(b'"');
                    self.pos += 1;
                }
                b'?' => {
                    raw.push(b'?');
                    self.pos += 1;
                }
                b'a' => {
                    raw.push(0x07);
                    self.pos += 1;
                }
                b'b' => {
                    raw.push(0x08);
                    self.pos += 1;
                }
                b'e' | b'E' => {
                    raw.push(0x1b);
                    self.pos += 1;
                }
                b'f' => {
                    raw.push(0x0c);
                    self.pos += 1;
                }
                b'n' => {
                    raw.push(b'\n');
                    self.pos += 1;
                }
                b'r' => {
                    raw.push(b'\r');
                    self.pos += 1;
                }
                b't' => {
                    raw.push(b'\t');
                    self.pos += 1;
                }
                b'v' => {
                    raw.push(0x0b);
                    self.pos += 1;
                }
                b'0'..=b'7' => {
                    let mut val: u32 = 0;
                    for _ in 0..3 {
                        if let Some(&d) = self.bytes.get(self.pos)
                            && (b'0'..=b'7').contains(&d)
                        {
                            val = (val << 3) | u32::from(d - b'0');
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let byte = (val & 0xFF) as u8;
                    if byte == 0 {
                        hit_nul = true;
                    } else {
                        raw.push(byte);
                    }
                }
                b'x' => {
                    self.pos += 1;
                    let (val, count) = self.read_hex_digits(2);
                    if count == 0 {
                        raw.extend_from_slice(b"\\x");
                    } else {
                        let byte = (val & 0xFF) as u8;
                        if byte == 0 {
                            hit_nul = true;
                        } else {
                            raw.push(byte);
                        }
                    }
                }
                b'u' | b'U' => {
                    let max_digits = if esc == b'u' { 4 } else { 8 };
                    self.pos += 1;
                    let (val, count) = self.read_hex_digits(max_digits);
                    if count == 0 {
                        raw.push(b'\\');
                        raw.push(esc);
                    } else if val == 0 {
                        hit_nul = true;
                    } else {
                        let ch = char::from_u32(val).unwrap_or(char::REPLACEMENT_CHARACTER);
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
                b'c' => {
                    self.pos += 1;
                    if let Some(&ctrl_src) = self.bytes.get(self.pos) {
                        self.pos += 1;
                        let ctrl = if ctrl_src == b'?' {
                            0x7f
                        } else {
                            ctrl_src.to_ascii_uppercase() ^ 0x40
                        };
                        if ctrl == 0 {
                            hit_nul = true;
                        } else {
                            raw.push(ctrl);
                        }
                    } else {
                        raw.extend_from_slice(b"\\c");
                    }
                }
                _ => {
                    // `\` + otro carácter conserva la barra.
                    raw.push(b'\\');
                    if let Some(ch) = self.bump_char() {
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
        }
        word.push_str(&String::from_utf8_lossy(&raw));
    }

    fn read_hex_digits(&mut self, max: usize) -> (u32, usize) {
        let mut val: u32 = 0;
        let mut count = 0;
        while count < max {
            let Some(&d) = self.bytes.get(self.pos) else {
                break;
            };
            let digit = match d {
                b'0'..=b'9' => u32::from(d - b'0'),
                b'a'..=b'f' => u32::from(d - b'a') + 10,
                b'A'..=b'F' => u32::from(d - b'A') + 10,
                _ => break,
            };
            val = (val << 4) | digit;
            self.pos += 1;
            count += 1;
        }
        (val, count)
    }

    /// Sustitución de comando `$(…)` o de proceso `<(…)` / `>(…)` (D9, D11).
    fn read_cmd_sub(&mut self, word: &mut String, deferred_cmds: &mut Vec<SimpleCommand>) {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        self.parse_scope(true, deferred_cmds);
        self.depth = saved_depth;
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
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        self.pos += 1; // salta `` ` `` de apertura
        let mut inner = String::new();
        while self.pos < self.bytes.len() {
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
        let mut sub = Lexer::new(&inner, next_depth, self.truncated);
        sub.parse_scope(false, deferred_cmds);
        word.push_str("$(...)");
    }

    /// Expansión aritmética `$((…))` (D4, D8, D9, D11).
    fn read_arith_expansion(&mut self, word: &mut String, deferred_cmds: &mut Vec<SimpleCommand>) {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        let mut paren_depth: usize = 0;
        while !*self.truncated {
            self.skip_continuations();
            if self.pos >= self.bytes.len() {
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
                            break;
                        }
                        self.pos += 1;
                    } else {
                        paren_depth -= 1;
                        self.pos += 1;
                    }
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
                    self.read_double_quoted(&mut dummy, deferred_cmds);
                }
                b'$' => {
                    let mut dummy = String::new();
                    let mut q = false;
                    self.read_dollar(&mut dummy, &mut q, deferred_cmds);
                }
                b'`' => {
                    let mut dummy = String::new();
                    self.read_backticks(false, &mut dummy, deferred_cmds);
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        self.depth = saved_depth;
        word.push_str("$(...)");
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
            if self.pos >= self.bytes.len() {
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
                    self.read_dollar(&mut dummy, &mut q, &mut local_deferred);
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

    /// Expansión de parámetro `${…}` (D4, D11): `#` nunca abre comentario y se respetan
    /// comillas y sustituciones internas.
    fn read_param_expansion(&mut self, word: &mut String, deferred_cmds: &mut Vec<SimpleCommand>) {
        let next_depth = self.depth + 1;
        if !self.enter_nested(next_depth) {
            return;
        }
        let saved_depth = self.depth;
        self.depth = next_depth;
        word.push_str("${");
        while !*self.truncated {
            self.skip_continuations();
            if self.pos >= self.bytes.len() {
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
                    self.read_single_quoted(word);
                }
                b'"' => {
                    self.read_double_quoted(word, deferred_cmds);
                }
                b'$' => {
                    let mut q = false;
                    self.read_dollar(word, &mut q, deferred_cmds);
                }
                b'`' => {
                    self.read_backticks(false, word, deferred_cmds);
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

    /// Consume en orden los cuerpos de los here-docs pendientes tras un `\n` (D10).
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
            let next_depth = self.depth + 1;
            if !self.enter_nested(next_depth) {
                break;
            }
            // D10.5: clasificar el cuerpo como hoy (sus líneas como comandos).
            let mut sub = Lexer::new(&body, next_depth, self.truncated);
            sub.parse_scope(false, deferred_cmds);
            // D10.5: si el delimitador no tenía comillas, extraer además `$(…)` y `` `…` ``
            // sin atender a comillas ni a `#`.
            if !ph.quoted && !*self.truncated {
                let saved_depth = self.depth;
                self.depth = next_depth;
                self.scan_raw_substitutions(&body, deferred_cmds);
                self.depth = saved_depth;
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

    /// Lee el cuerpo de un here-doc hasta la línea que coincide exactamente con `delim` (D10.3).
    fn read_heredoc_body(&mut self, delim: &str, strip_tabs: bool, quoted: bool) -> String {
        let mut body = String::new();
        while self.pos < self.bytes.len() {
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
                // Delimitador sin comillas: la continuación de línea `\<LF>` se une antes de comparar.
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
                    let part = if strip_tabs {
                        line.trim_start_matches('\t')
                    } else {
                        line
                    };
                    if has_nl && has_odd_trailing_backslashes(part) {
                        logical.push_str(&part[..part.len() - 1]);
                        if self.pos >= self.bytes.len() {
                            break;
                        }
                        continue;
                    }
                    logical.push_str(part);
                    ended_with_nl = has_nl;
                    break;
                }
                if logical == delim {
                    break;
                }
                body.push_str(&logical);
                if ended_with_nl {
                    body.push('\n');
                }
            }
        }
        body
    }

    /// Busca `$(…)` y `` `…` `` en `text` sin atender a comillas ni a `#` (D4 para comentarios y
    /// D10.5 para cuerpos de here-doc sin comillas).
    fn scan_raw_substitutions(&mut self, text: &str, out: &mut Vec<SimpleCommand>) {
        if *self.truncated || (!text.contains('$') && !text.contains('`')) {
            return;
        }
        let mut sub = Lexer::new(text, self.depth, self.truncated);
        while !*sub.truncated && sub.pos < sub.bytes.len() {
            match sub.bytes[sub.pos] {
                b'$' => {
                    let next = sub.skip_continuations_at(sub.pos + 1);
                    if sub.bytes.get(next) == Some(&b'(') {
                        let next2 = sub.skip_continuations_at(next + 1);
                        let mut dummy = String::new();
                        if sub.bytes.get(next2) == Some(&b'(') {
                            sub.pos = next2 + 1;
                            sub.read_arith_expansion(&mut dummy, out);
                        } else {
                            sub.pos = next + 1;
                            sub.read_cmd_sub(&mut dummy, out);
                        }
                    } else {
                        sub.pos += 1;
                    }
                }
                b'`' => {
                    let mut dummy = String::new();
                    sub.read_backticks(false, &mut dummy, out);
                }
                _ => {
                    sub.pos += 1;
                }
            }
        }
    }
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
             p1() {{ printf 'CMD\\0p1\\0%d\\0' \"$#\" >&9; if [ \"$#\" -gt 0 ]; then printf '%s\\0' \"$@\" >&9; fi; }}\n\
             p2() {{ printf 'CMD\\0p2\\0%d\\0' \"$#\" >&9; if [ \"$#\" -gt 0 ]; then printf '%s\\0' \"$@\" >&9; fi; }}\n\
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
            } else {
                for call in &bash_calls {
                    assert!(
                        parsed_p_calls.contains(call),
                        "divergencia con bash {version:?} en {script:?}:\n  bash ejecutó: {call:?}\n  parse entregó: {parsed_p_calls:?}"
                    );
                }
                assert_eq!(
                    parsed_p_calls.len(),
                    bash_calls.len(),
                    "cantidad distinta de llamadas p1/p2 con bash {version:?} en {script:?}:\n  bash: {bash_calls:?}\n  parse: {parsed_p_calls:?}"
                );
            }
            checked += 1;
        }
        assert!(checked >= 30, "muy pocos casos corridos: {checked}");
    }
}
