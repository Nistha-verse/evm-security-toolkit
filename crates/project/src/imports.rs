#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedImport {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Identifier(String),
    String(String),
    Symbol(char),
}

pub(crate) fn parse_imports(source: &str) -> (Vec<ParsedImport>, Vec<String>) {
    let (tokens, mut errors) = tokenize(source);
    let mut imports = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index] != Token::Identifier("import".to_owned()) {
            index += 1;
            continue;
        }
        index += 1;
        let mut path = None;
        let mut terminated = false;
        while index < tokens.len() {
            match &tokens[index] {
                Token::String(value) if path.is_none() => path = Some(value.clone()),
                Token::Symbol(';') => {
                    terminated = true;
                    index += 1;
                    break;
                }
                Token::Identifier(value) if value == "import" => break,
                _ => {}
            }
            index += 1;
        }
        match (path, terminated) {
            (Some(path), true) => imports.push(ParsedImport { path }),
            (Some(_), false) => {
                errors.push("Import declaration is missing a semicolon.".to_owned())
            }
            (None, _) => errors.push("Import declaration has no quoted path.".to_owned()),
        }
    }
    (imports, errors)
}

fn tokenize(source: &str) -> (Vec<Token>, Vec<String>) {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut errors = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        match bytes[cursor] {
            byte if byte.is_ascii_whitespace() => cursor += 1,
            b'/' if bytes.get(cursor + 1) == Some(&b'/') => {
                cursor += 2;
                while cursor < bytes.len() && bytes[cursor] != b'\n' {
                    cursor += 1;
                }
            }
            b'/' if bytes.get(cursor + 1) == Some(&b'*') => {
                cursor += 2;
                let start = cursor;
                while cursor + 1 < bytes.len()
                    && !(bytes[cursor] == b'*' && bytes[cursor + 1] == b'/')
                {
                    cursor += 1;
                }
                if cursor + 1 < bytes.len() {
                    cursor += 2;
                } else {
                    errors.push(format!("Unterminated block comment at byte {start}."));
                    cursor = bytes.len();
                }
            }
            b'"' | b'\'' => {
                let quote = bytes[cursor];
                let start = cursor + 1;
                cursor += 1;
                let mut value = String::new();
                let mut closed = false;
                while cursor < bytes.len() {
                    match bytes[cursor] {
                        byte if byte == quote => {
                            closed = true;
                            cursor += 1;
                            break;
                        }
                        b'\\' if cursor + 1 < bytes.len() => {
                            cursor += 1;
                            let escaped = bytes[cursor];
                            value.push(match escaped {
                                b'n' => '\n',
                                b'r' => '\r',
                                b't' => '\t',
                                other => other as char,
                            });
                            cursor += 1;
                        }
                        byte if byte.is_ascii() => {
                            value.push(byte as char);
                            cursor += 1;
                        }
                        _ => {
                            let tail = &source[cursor..];
                            if let Some(character) = tail.chars().next() {
                                value.push(character);
                                cursor += character.len_utf8();
                            } else {
                                break;
                            }
                        }
                    }
                }
                if closed {
                    tokens.push(Token::String(value));
                } else {
                    errors.push(format!("Unterminated string literal at byte {start}."));
                    break;
                }
            }
            byte if is_identifier_start(byte) => {
                let start = cursor;
                cursor += 1;
                while cursor < bytes.len() && is_identifier_continue(bytes[cursor]) {
                    cursor += 1;
                }
                tokens.push(Token::Identifier(source[start..cursor].to_owned()));
            }
            byte => {
                tokens.push(Token::Symbol(byte as char));
                cursor += 1;
            }
        }
    }
    (tokens, errors)
}

fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$'
}

fn is_identifier_continue(byte: u8) -> bool {
    is_identifier_start(byte) || byte.is_ascii_digit()
}
