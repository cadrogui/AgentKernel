//! Partición de un comando de shell en comandos simples, sin ejecutar nada.
//!
//! Alcanza para clasificar: comillas simples y dobles, escapes, operadores de control
//! (`&&`, `||`, `;`, `|`, `&`, salto de línea) y sustituciones `$(...)` y `` `...` ``, cuyo
//! contenido se devuelve como un comando más. No expande variables ni globs: lo que no se
//! entiende se clasifica como desconocido (R2), nunca como lectura.

/// Comandos simples de `src`, cada uno como lista de palabras.
pub fn simple_commands(src: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    split_into(src, &mut out);
    out.retain(|words| !words.is_empty());
    out
}

fn split_into(src: &str, out: &mut Vec<Vec<String>>) {
    let chars: Vec<char> = src.chars().collect();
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
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' => {
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    word.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    } else if chars[i] == '$' && chars.get(i + 1) == Some(&'(') {
                        let (inner, end) = balanced(&chars, i + 2);
                        split_into(&inner, out);
                        word.push_str("$(...)");
                        i = end;
                        continue;
                    } else if chars[i] == '`' {
                        let (inner, end) = until(&chars, i + 1, '`');
                        split_into(&inner, out);
                        word.push_str("$(...)");
                        i = end;
                        continue;
                    }
                    word.push(chars[i]);
                    i += 1;
                }
            }
            '\\' => {
                in_word = true;
                if let Some(&next) = chars.get(i + 1) {
                    word.push(next);
                    i += 1;
                }
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                let (inner, end) = balanced(&chars, i + 2);
                split_into(&inner, out);
                in_word = true;
                word.push_str("$(...)");
                i = end;
                continue;
            }
            '`' => {
                let (inner, end) = until(&chars, i + 1, '`');
                split_into(&inner, out);
                in_word = true;
                word.push_str("$(...)");
                i = end;
                continue;
            }
            ';' | '|' | '&' | '\n' | '(' | ')' => {
                flush(&mut word, &mut in_word, &mut words);
                if !words.is_empty() {
                    out.push(std::mem::take(&mut words));
                }
            }
            c if c.is_whitespace() => flush(&mut word, &mut in_word, &mut words),
            c => {
                in_word = true;
                word.push(c);
            }
        }
        i += 1;
    }
    flush(&mut word, &mut in_word, &mut words);
    if !words.is_empty() {
        out.push(words);
    }
}

/// Contenido de `$(` … `)` desde `start` (ya pasado el paréntesis) y el índice siguiente.
fn balanced(chars: &[char], start: usize) -> (String, usize) {
    let mut depth = 1;
    let mut i = start;
    while i < chars.len() {
        match chars[i] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (chars[start..i].iter().collect(), i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (chars[start..].iter().collect(), chars.len())
}

fn until(chars: &[char], start: usize, end: char) -> (String, usize) {
    let stop = chars[start..]
        .iter()
        .position(|&c| c == end)
        .map_or(chars.len(), |p| start + p);
    (
        chars[start..stop].iter().collect(),
        (stop + 1).min(chars.len()),
    )
}

#[cfg(test)]
mod tests {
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
}
