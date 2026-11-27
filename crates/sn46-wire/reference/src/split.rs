//! The event-stream rules over a whole buffer: no chunks, no state, one obvious loop.

/// One block: everything up to and including a blank line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub raw: Vec<u8>,
    /// The data lines joined with LF.
    pub data: Option<Vec<u8>>,
    pub data_lines: u32,
    pub comments: u32,
    pub fields: u32,
    /// Bytes of `raw` that were in the stream (the rest completes a tail without its blank line).
    pub received_len: usize,
}

struct Open {
    start: usize,
    data: Option<Vec<u8>>,
    data_lines: u32,
    comments: u32,
    fields: u32,
}

impl Open {
    fn at(start: usize) -> Self {
        Self { start, data: None, data_lines: 0, comments: 0, fields: 0 }
    }
    fn line(&mut self, line: &[u8]) {
        if line.first() == Some(&b':') {
            self.comments += 1;
            return;
        }
        let (name, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => (&line[..colon], line[colon + 1..].strip_prefix(b" ").unwrap_or(&line[colon + 1..])),
            None => (line, &b""[..]),
        };
        if name != b"data" {
            self.fields += 1;
            return;
        }
        self.data_lines += 1;
        match &mut self.data {
            None => self.data = Some(value.to_vec()),
            Some(data) => {
                data.push(b'\n');
                data.extend_from_slice(value);
            }
        }
    }
    fn close(self, raw: Vec<u8>, received_len: usize) -> Block {
        Block { raw, data: self.data, data_lines: self.data_lines, comments: self.comments, fields: self.fields, received_len }
    }
}

/// Splits a whole, cleanly ended stream. The flag says the stream failed at an event above `limit` bytes (the
/// blocks before it are returned).
pub fn split(stream: &[u8], limit: usize) -> (Vec<Block>, bool) {
    let s = stream.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(stream);
    let mut blocks = Vec::new();
    let mut open = Open::at(0);
    let mut line_start = 0;
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\n' && s[i] != b'\r' {
            i += 1;
            continue;
        }
        let next = if s[i] == b'\r' && s.get(i + 1) == Some(&b'\n') { i + 2 } else { i + 1 };
        let line = &s[line_start..i];
        line_start = next;
        i = next;
        if !line.is_empty() {
            open.line(line);
            continue;
        }
        if next - open.start > limit {
            return (blocks, true);
        }
        let start = open.start;
        blocks.push(std::mem::replace(&mut open, Open::at(next)).close(s[start..next].to_vec(), next - start));
    }
    let tail = &s[open.start..];
    if tail.len() > limit {
        return (blocks, true);
    }
    if tail.is_empty() {
        return (blocks, false);
    }
    // A tail without its blank line is completed. After a CR an LF would only make it a CRLF, so two are needed.
    let added: &[u8] = if line_start < s.len() {
        open.line(&s[line_start..]);
        b"\n\n"
    } else if tail.last() == Some(&b'\r') {
        b"\n\n"
    } else {
        b"\n"
    };
    blocks.push(open.close([tail, added].concat(), tail.len()));
    (blocks, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rules() {
        let (blocks, failed) = split(b"\xEF\xBB\xBF: c\ndata: a\r\ndata:b\rid: 1\ndata\n\n\ndata: tail", 1 << 20);
        assert!(!failed);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].data.as_deref(), Some(&b"a\nb\n"[..]));
        assert_eq!((blocks[0].data_lines, blocks[0].comments, blocks[0].fields), (3, 1, 1));
        assert_eq!(blocks[1].raw, b"\n");
        assert_eq!(blocks[2].raw, b"data: tail\n\n");
        assert_eq!(blocks[2].received_len, 10);
        assert_eq!(split(b"data: x\r", 99).0[0].raw, b"data: x\r\n\n");
        assert_eq!(split(b"data: x\n\r", 99).0[0].received_len, 9);
        assert!(split(b"data: 123456\n\n", 5).1);
    }
}
