//! Minimal zero-dependency JSON-RPC 1.0/2.0 request parser and error formatter.
//!
//! Explicitly rejects JSON-RPC batch arrays (`[...]`) with `-32600` and malformed JSON
//! with `-32700`, matching `doc/mastercoin/OMNILAB-EVAL.md` §2(a).

const MAX_JSON_DEPTH: usize = 32;
const MAX_ID_STRING_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcRequest {
    pub id_raw: String,
    pub method: String,
    /// First string element of `params` (if `params` is an array starting with a string).
    pub first_param_str: Option<String>,
    /// Number of elements when `params` is a JSON array (`None` if omitted or object).
    pub param_array_len: Option<usize>,
    /// Canonical re-serialized JSON-RPC 2.0 request body safe to forward to `omnicored`
    /// (eliminates duplicate-key parser differentials).
    pub canonical_body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcParseError {
    ParseError(String),     // -32700
    InvalidRequest(String), // -32600
}

pub fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn format_jsonrpc_error(id_raw: &str, code: i32, message: &str) -> String {
    let escaped = escape_json_string(message);
    format!(
        "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{},\"message\":\"{}\"}},\"id\":{}}}",
        code, escaped, id_raw
    )
}

/// Parse a single JSON-RPC request object from raw UTF-8 bytes, rejecting duplicate or unknown
/// top-level keys and producing a canonical re-serialized JSON-RPC 2.0 payload.
pub fn parse_jsonrpc_request(body: &[u8]) -> Result<JsonRpcRequest, JsonRpcParseError> {
    let s = std::str::from_utf8(body)
        .map_err(|_| JsonRpcParseError::ParseError("invalid UTF-8".to_string()))?;
    let mut p = Parser::new(s);
    p.skip_ws();
    match p.peek() {
        Some(b'[') => {
            return Err(JsonRpcParseError::InvalidRequest(
                "JSON-RPC batch requests are not supported".to_string(),
            ));
        }
        Some(b'{') => {}
        _ => {
            return Err(JsonRpcParseError::ParseError(
                "expected JSON object".to_string(),
            ));
        }
    }

    let mut seen_jsonrpc = false;
    let mut seen_method = false;
    let mut seen_id = false;
    let mut seen_params = false;

    let mut id_raw = "null".to_string();
    let mut method: Option<String> = None;
    let mut first_param_str: Option<String> = None;
    let mut param_array_len: Option<usize> = None;
    let mut params_raw = "[]".to_string();

    p.pos += 1; // '{'
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let key = p.parse_string()?;
            p.skip_ws();
            p.expect(b':')?;
            p.skip_ws();

            match key.as_str() {
                "jsonrpc" => {
                    if seen_jsonrpc {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "duplicate 'jsonrpc' field".to_string(),
                        ));
                    }
                    seen_jsonrpc = true;
                    if p.peek() != Some(b'"') {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "'jsonrpc' must be a string".to_string(),
                        ));
                    }
                    let ver = p.parse_string()?;
                    if ver != "1.0" && ver != "2.0" {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "unsupported 'jsonrpc' version".to_string(),
                        ));
                    }
                }
                "method" => {
                    if seen_method {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "duplicate 'method' field".to_string(),
                        ));
                    }
                    seen_method = true;
                    if p.peek() != Some(b'"') {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "method must be a string".to_string(),
                        ));
                    }
                    method = Some(p.parse_string()?);
                }
                "id" => {
                    if seen_id {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "duplicate 'id' field".to_string(),
                        ));
                    }
                    seen_id = true;
                    id_raw = p.parse_canonical_id()?;
                }
                "params" => {
                    if seen_params {
                        return Err(JsonRpcParseError::InvalidRequest(
                            "duplicate 'params' field".to_string(),
                        ));
                    }
                    seen_params = true;
                    let params_start = p.pos;
                    match p.peek() {
                        Some(b'[') => {
                            p.pos += 1;
                            p.skip_ws();
                            if p.peek() == Some(b']') {
                                p.pos += 1;
                                param_array_len = Some(0);
                            } else {
                                let mut count = 1usize;
                                if p.peek() == Some(b'"') {
                                    first_param_str = Some(p.parse_string()?);
                                } else {
                                    p.skip_value(1)?;
                                }
                                loop {
                                    p.skip_ws();
                                    match p.peek() {
                                        Some(b',') => {
                                            p.pos += 1;
                                            p.skip_ws();
                                            p.skip_value(1)?;
                                            count += 1;
                                        }
                                        Some(b']') => {
                                            p.pos += 1;
                                            break;
                                        }
                                        _ => {
                                            return Err(JsonRpcParseError::ParseError(
                                                "unterminated params array".to_string(),
                                            ));
                                        }
                                    }
                                }
                                param_array_len = Some(count);
                            }
                            params_raw = p.s[params_start..p.pos].trim().to_string();
                        }
                        Some(b'{') => {
                            p.skip_value(1)?;
                            params_raw = p.s[params_start..p.pos].trim().to_string();
                        }
                        Some(b'n') if p.s[p.pos..].starts_with("null") => {
                            p.pos += 4;
                            param_array_len = Some(0);
                            params_raw = "[]".to_string();
                        }
                        _ => {
                            return Err(JsonRpcParseError::InvalidRequest(
                                "'params' must be an array, object, or null".to_string(),
                            ));
                        }
                    }
                }
                _ => {
                    return Err(JsonRpcParseError::InvalidRequest(
                        "unknown top-level JSON-RPC field".to_string(),
                    ));
                }
            }

            p.skip_ws();
            match p.peek() {
                Some(b',') => p.pos += 1,
                Some(b'}') => {
                    p.pos += 1;
                    break;
                }
                _ => {
                    return Err(JsonRpcParseError::ParseError(
                        "expected ',' or '}' in JSON object".to_string(),
                    ));
                }
            }
        }
    }

    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonRpcParseError::ParseError(
            "trailing characters after JSON object".to_string(),
        ));
    }

    let method = method.ok_or_else(|| {
        JsonRpcParseError::InvalidRequest("missing 'method' field".to_string())
    })?;

    let canonical_body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"{}\",\"params\":{}}}",
        id_raw,
        escape_json_string(&method),
        params_raw
    )
    .into_bytes();

    Ok(JsonRpcRequest {
        id_raw,
        method,
        first_param_str,
        param_array_len,
        canonical_body,
    })
}

fn parse_hex4(bytes: &[u8]) -> Result<u16, JsonRpcParseError> {
    if bytes.len() < 4 {
        return Err(JsonRpcParseError::ParseError("short \\u escape".into()));
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(JsonRpcParseError::ParseError("bad \\u escape".into())),
        };
        val = (val << 4) | u16::from(d);
    }
    Ok(val)
}

struct Parser<'a> {
    s: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), JsonRpcParseError> {
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(JsonRpcParseError::ParseError(format!(
                "expected '{}'",
                ch as char
            )))
        }
    }

    fn parse_canonical_id(&mut self) -> Result<String, JsonRpcParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok("null".to_string())
            }
            Some(b'"') => {
                let s = self.parse_string()?;
                if s.len() > MAX_ID_STRING_BYTES {
                    return Err(JsonRpcParseError::InvalidRequest(
                        "JSON-RPC id string exceeds 256 bytes".to_string(),
                    ));
                }
                Ok(format!("\"{}\"", escape_json_string(&s)))
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.pos;
                self.skip_number()?;
                let num = &self.s[start..self.pos];
                if num.len() > 64 {
                    return Err(JsonRpcParseError::InvalidRequest(
                        "JSON-RPC numeric id too long".to_string(),
                    ));
                }
                Ok(num.to_string())
            }
            _ => Err(JsonRpcParseError::InvalidRequest(
                "JSON-RPC 'id' must be string, number, or null".to_string(),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonRpcParseError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| JsonRpcParseError::ParseError("unterminated escape".into()))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = parse_hex4(&self.bytes[self.pos..])?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High UTF-16 surrogate MUST be followed by \uDC00..\uDFFF
                            if self.pos + 6 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(JsonRpcParseError::ParseError(
                                    "unpaired UTF-16 high surrogate".into(),
                                ));
                            }
                            let low = parse_hex4(&self.bytes[self.pos + 2..])?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonRpcParseError::ParseError(
                                    "invalid UTF-16 low surrogate".into(),
                                ));
                            }
                            self.pos += 6;
                            let scalar = 0x1_0000
                                + (((u32::from(code) - 0xD800) << 10)
                                    | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(scalar).ok_or_else(|| {
                                JsonRpcParseError::ParseError("invalid surrogate scalar".into())
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonRpcParseError::ParseError(
                                "unpaired UTF-16 low surrogate".into(),
                            ));
                        } else if let Some(c) = char::from_u32(u32::from(code)) {
                            out.push(c);
                        } else {
                            return Err(JsonRpcParseError::ParseError(
                                "invalid unicode scalar".into(),
                            ));
                        }
                    }
                    _ => return Err(JsonRpcParseError::ParseError("invalid escape".into())),
                }
            } else if b < 0x20 {
                return Err(JsonRpcParseError::ParseError(
                    "unescaped control character in string".into(),
                ));
            } else {
                let ch = self.s[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| JsonRpcParseError::ParseError("utf8 error".into()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonRpcParseError::ParseError("unterminated string".into()))
    }

    fn skip_number(&mut self) -> Result<(), JsonRpcParseError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonRpcParseError::ParseError(
                    "leading zero in JSON number".into(),
                ));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if self.pos == start {
            return Err(JsonRpcParseError::ParseError("invalid number".into()));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac {
                return Err(JsonRpcParseError::ParseError("invalid fraction".into()));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp {
                return Err(JsonRpcParseError::ParseError("invalid exponent".into()));
            }
        }
        Ok(())
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), JsonRpcParseError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonRpcParseError::ParseError(
                "JSON nesting depth exceeded".into(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(JsonRpcParseError::ParseError(
                                "malformed nested object".into(),
                            ));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(JsonRpcParseError::ParseError(
                                "malformed nested array".into(),
                            ));
                        }
                    }
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(JsonRpcParseError::ParseError("unexpected token".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_and_reject_batch_and_malformed() {
        let req = parse_jsonrpc_request(
            br#"{"jsonrpc":"2.0","id":42,"method":"sendrawtransaction","params":["deadbeef"]}"#,
        )
        .unwrap();
        assert_eq!(req.id_raw, "42");
        assert_eq!(req.method, "sendrawtransaction");
        assert_eq!(req.first_param_str.as_deref(), Some("deadbeef"));
        assert_eq!(req.param_array_len, Some(1));
        assert_eq!(
            std::str::from_utf8(&req.canonical_body).unwrap(),
            r#"{"jsonrpc":"2.0","id":42,"method":"sendrawtransaction","params":["deadbeef"]}"#
        );

        // Batch array explicitly rejected with -32600
        assert!(matches!(
            parse_jsonrpc_request(br#"[{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo"}]"#),
            Err(JsonRpcParseError::InvalidRequest(_))
        ));

        // Malformed JSON rejected with -32700
        assert!(matches!(
            parse_jsonrpc_request(br#"{"jsonrpc":"2.0", invalid"#),
            Err(JsonRpcParseError::ParseError(_))
        ));
    }

    #[test]
    fn test_rejects_duplicate_keys_utf8_boundary_panic_and_lone_surrogates() {
        // 1. Duplicate "method" smuggling attempt MUST be rejected (-32600)
        let smuggled_method =
            br#"{"jsonrpc":"2.0","id":1,"method":"dumpprivkey","method":"omni_getinfo","params":[]}"#;
        assert!(matches!(
            parse_jsonrpc_request(smuggled_method),
            Err(JsonRpcParseError::InvalidRequest(_))
        ));

        // 2. Duplicate "params" smuggling attempt MUST be rejected (-32600)
        let smuggled_params =
            br#"{"jsonrpc":"2.0","id":1,"method":"sendrawtransaction","params":["bad"],"params":["good"]}"#;
        assert!(matches!(
            parse_jsonrpc_request(smuggled_params),
            Err(JsonRpcParseError::InvalidRequest(_))
        ));

        // 3. Multi-byte UTF-8 immediately after `\u` MUST NOT panic on char boundary!
        let multibyte_u = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\uéaa\"}";
        assert!(matches!(
            parse_jsonrpc_request(multibyte_u.as_bytes()),
            Err(JsonRpcParseError::ParseError(_))
        ));

        // 4. Lone UTF-16 surrogate rejected, valid surrogate pair accepted
        let lone_surrogate = br#"{"jsonrpc":"2.0","id":1,"method":"\uD800"}"#;
        assert!(matches!(
            parse_jsonrpc_request(lone_surrogate),
            Err(JsonRpcParseError::ParseError(_))
        ));

        let valid_surrogate =
            br#"{"jsonrpc":"2.0","id":1,"method":"omni_getinfo","params":["\uD83D\uDE80"]}"#;
        let ok = parse_jsonrpc_request(valid_surrogate).unwrap();
        assert_eq!(ok.first_param_str.as_deref(), Some("🚀"));

        // 5. Deeply nested JSON rejected cleanly without stack overflow
        let mut deep = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"omni_getinfo","params":"#);
        for _ in 0..40 {
            deep.push('[');
        }
        for _ in 0..40 {
            deep.push(']');
        }
        deep.push('}');
        assert!(matches!(
            parse_jsonrpc_request(deep.as_bytes()),
            Err(JsonRpcParseError::ParseError(_))
        ));
    }
}
