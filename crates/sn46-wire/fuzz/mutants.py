#!/usr/bin/env python3
"""Mutation check of the fuzz harness: does "the fuzzers found nothing" mean anything?

Each mutant is one deliberate bug in sn46-wire. For each one, a copy of the crate is patched, the fuzz target
that should notice is rebuilt and run on the saved corpus for at most LIMIT seconds. A mutant that survives is
a blind spot in the harness. Nothing in the real source tree is touched: the work happens in a copy.

    python3 fuzz/mutants.py            (from crates/sn46-wire; one core; results in fuzz/mutants-results.txt)
"""
import os, shutil, subprocess, sys, tempfile, time

CRATE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMIT = int(os.environ.get("LIMIT", "60"))
WORK = os.environ.get("MUTANTS_DIR", os.path.join(tempfile.gettempdir(), "sn46-wire-mutants"))

# (name, file, text to find (exactly once), replacement, fuzz target that must notice)
MUTANTS = [
    ("json: a lone low surrogate is accepted", "src/json.rs",
     "    if (0xDC00..=0xDFFF).contains(&first) {\n        return None;\n    }\n", "", "classify"),
    ("json: a number may start with zeros", "src/json.rs",
     "        b'0' => at = at.checked_add(1)?,", "        b'0' => at = digits(s, at),", "classify"),
    ("json: nesting limit off by one", "src/json.rs",
     "        if self.depth >= self.depth_max {", "        if self.depth > self.depth_max {", "rewrite"),
    ("json: raw control characters pass in long strings", "src/json.rs",
     "    if control != 0 {\n        return None;\n    }\n", "    let _ = control;\n", "classify"),
    ("json: escaped keys are compared as written", "src/json.rs",
     "    if !member.key_escaped {\n        debug_assert!(!inner.contains(&b'\\\\'));\n        return inner;\n    }",
     "    if !member.key_escaped || true {\n        return inner;\n    }", "rewrite_keys"),
    ("json: cutting a member ignores the comma rule", "src/json.rs",
     "        if let (true, Some(comma)) = (self.kept_any, self.comma) {",
     "        if let (true, true, Some(comma)) = (false, self.kept_any, self.comma) {", "clean"),
    ("json: escapes count as their bytes in text lengths", "src/json.rs",
     "        let extra = u32::try_from(consumed.saturating_sub(1)).unwrap_or(0);",
     "        let extra = u32::try_from(consumed.saturating_sub(consumed)).unwrap_or(0);", "classify"),
    ("json: model ids are compared without decoding escapes", "src/json.rs",
     "pub(crate) fn text_equals(inner: &[u8], escaped: bool, expected: &[u8]) -> bool {\n    if !escaped {",
     "pub(crate) fn text_equals(inner: &[u8], escaped: bool, expected: &[u8]) -> bool {\n    if !escaped || true {", "classify"),
    ("sse: a CR at the end of a chunk ends the line at once", "src/sse.rs",
     "        None if at_end => Some(after),\n        None => None,", "        None if at_end => Some(after),\n        None => Some(after),", "split_chunks"),
    ("sse: half a byte-order mark is swallowed", "src/sse.rs",
     "            } else {\n                self.release_bom_prefix();\n            }", "            } else {\n                self.bom = Bom::Done;\n            }", "split_chunks"),
    # (With one byte of slack this mutant changes nothing that can be observed: the event is still refused when
    # it completes, and limit + 2 held bytes are allowed. Eight bytes break the bound on held bytes.)
    ("sse: an open event may pass the limit by eight bytes", "src/sse.rs",
     "    if buffer.len().saturating_sub(block_start).saturating_sub(pass.added_len) > pass.limit {",
     "    if buffer.len().saturating_sub(block_start).saturating_sub(pass.added_len) > pass.limit.saturating_add(8) {", "split_chunks"),
    ("sse: any field starting with `data` is data", "src/sse.rs",
     "    if name != b\"data\" {", "    if !name.starts_with(b\"data\") {", "split_chunks"),
    ("sse: a tail ending in CR gets one LF", "src/sse.rs",
     "            if self.scan.line_start == self.scan.scan_from { b\"\" } else { b\"\\n\\n\" }",
     "            if self.scan.line_start == self.scan.scan_from { b\"\" } else { b\"\\n\" }", "split_chunks"),
    ("classify: the cached spellings may disagree", "src/classify.rs",
     "            (Some(standard), Some(vendor)) if standard != vendor => {", "            (Some(standard), Some(vendor)) if standard > vendor => {", "classify"),
    ("classify: a second `choices` is not refused", "src/classify.rs",
     "            once(seen, CHOICES)?;", "            let _ = once(seen, CHOICES);", "chunk_built"),
    ("classify: an empty tool_calls array is a token", "src/classify.rs",
     "    if d.get(first) != Some(&b']') {", "    if d.get(first) != Some(&b'}') {", "classify"),
    ("classify: both reasoning spellings are counted", "src/classify.rs",
     "                let reasoning = text.reasoning_content.or(text.reasoning).unwrap_or(0);",
     "                let reasoning = text.reasoning_content.unwrap_or(0).saturating_add(text.reasoning.unwrap_or(0));", "classify"),
    ("classify: `message` is not cleaned like `delta`", "src/classify.rs",
     "        b\"message\" => message(d, at, editor),", "        b\"message\" => json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(3)),", "chunk_built"),
    ("rewrite: U+017F does not fold to s", "src/rewrite.rs",
     "        '\\u{17F}' => Ok(Some(b's')),", "        '\\u{17F}' => Err(()),", "rewrite_keys"),
    ("rewrite: every `model` member is rewritten, not the first only", "src/rewrite.rs",
     "                Rule::Model if rewritten.model_members == 0 => {", "                Rule::Model if rewritten.model_members < 2 => {", "rewrite"),
    ("rewrite: the customer's `stream_options` stays", "src/rewrite.rs",
     "    &[\"reasoning\", \"max_tokens\", \"max_completion_tokens\", \"stream\", \"stream_options\"];",
     "    &[\"reasoning\", \"max_tokens\", \"max_completion_tokens\", \"stream\"];", "rewrite"),
    ("rewrite: a control character in a key is ignored", "src/rewrite.rs",
     "        if character.is_ascii_control() {\n            return Folded::Control;\n        }\n", "", "rewrite_keys"),
    ("rewrite: bytes after the object are accepted", "src/rewrite.rs",
     "                Step::End(after) if json::ws(body, after) == body.len() => break,",
     "                Step::End(after) if json::ws(body, after) <= body.len() => break,", "rewrite"),
    ("rewrite: a second `messages` is not refused", "src/rewrite.rs",
     "                duplicate |= guarded_seen & bit != 0;", "                duplicate |= guarded_seen & bit != 0 && bit == 0;", "rewrite"),
    ("clean: a strip rule applies in every scope", "src/clean.rs",
     "    rules.iter().any(|rule| rule.scope == scope && rule.key.as_bytes() == key)",
     "    rules.iter().any(|rule| (rule.scope == scope || true) && rule.key.as_bytes() == key)", "clean"),
    ("clean: provider errors are forwarded", "src/clean.rs",
     "        } else if verdict.signal == Signal::Error {", "        } else if verdict.signal == Signal::Error && false {", "clean"),
    ("clean: a bare CR is forwarded as received", "src/clean.rs",
     "            if !has_bare_cr(event.raw.get(span.end..).unwrap_or(&[])) {",
     "            if !has_bare_cr(event.raw.get(span.end..).unwrap_or(&[])) || true {", "clean"),
    ("clean: comments with any byte are forwarded", "src/clean.rs",
     "    raw.iter().all(|&byte| matches!(byte, 0x20..=0x7E | b'\\t' | b'\\r' | b'\\n')) && !has_bare_cr(raw)",
     "    raw.iter().all(|&byte| matches!(byte, 0x20..=0xFF | b'\\t' | b'\\r' | b'\\n')) && !has_bare_cr(raw)", "clean"),
]

def run(command, cwd, log=None, timeout=None):
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "1")
    out = open(log, "wb") if log else subprocess.DEVNULL
    try:
        return subprocess.run(command, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        return -1

def main():
    copy = os.path.join(WORK, "sn46-router", "crates", "sn46-wire")
    os.makedirs(os.path.dirname(copy), exist_ok=True)
    for name, target in (("sn46-types", os.path.join(os.path.dirname(CRATE), "sn46-types")),):
        link = os.path.join(os.path.dirname(copy), name)
        if not os.path.exists(link):
            os.symlink(target, link)
    # sn46-types inherits its edition and lints from the workspace root: the copy needs one too.
    shutil.copy(os.path.join(CRATE, "..", "..", "Cargo.toml"), os.path.join(WORK, "sn46-router", "Cargo.toml"))
    proto = os.path.join(WORK, "proto")
    if not os.path.exists(proto):
        os.symlink(os.path.normpath(os.path.join(CRATE, "..", "..", "..", "proto")), proto)
    for part in ("src", "Cargo.toml", "reference/src", "reference/Cargo.toml", "fuzz/fuzz_targets", "fuzz/Cargo.toml", "fuzz/corpus", "fuzz/dict", "tests/fixtures"):
        source, dest = os.path.join(CRATE, part), os.path.join(copy, part)
        if os.path.isdir(source):
            shutil.rmtree(dest, ignore_errors=True)
            shutil.copytree(source, dest)
        else:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(source, dest)
    only = [int(a) for a in sys.argv[1:]]
    results = []
    def fuzz(target, seconds, log):
        if run(["cargo", "+nightly", "fuzz", "build", target], copy, log + ".build") != 0:
            return "BUILD FAILED"
        started = time.time()
        code = run(["cargo", "+nightly", "fuzz", "run", target, "--", f"-max_total_time={seconds}", "-dict=fuzz/dict/wire.dict",
                    "-max_len=2048", "-timeout=30", f"-artifact_prefix={log}."], copy, log, timeout=seconds + 120)
        return ("caught in %.0f s" % (time.time() - started)) if code != 0 else "SURVIVED"
    logs = os.path.join(WORK, "logs")
    os.makedirs(logs, exist_ok=True)
    if not only:
        for target in sorted({m[4] for m in MUTANTS}):
            verdict = fuzz(target, 20, os.path.join(logs, f"baseline-{target}.log"))
            print(f"baseline {target}: {'clean' if verdict == 'SURVIVED' else verdict}", flush=True)
            if verdict != "SURVIVED":
                sys.exit("the unmutated code does not pass: fix that first")
    for number, (name, path, find, replace, target) in enumerate(MUTANTS, 1):
        if only and number not in only:
            continue
        original = open(os.path.join(CRATE, path), encoding="utf-8").read()
        if original.count(find) != 1:
            results.append((number, name, target, f"NOT APPLIED ({original.count(find)} matches)"))
            print(results[-1], flush=True)
            continue
        mutated = os.path.join(copy, path)
        open(mutated, "w", encoding="utf-8").write(original.replace(find, replace))
        try:
            verdict = fuzz(target, LIMIT, os.path.join(logs, f"mutant-{number:02}.log"))
        finally:
            open(mutated, "w", encoding="utf-8").write(original)
        results.append((number, name, target, verdict))
        print(results[-1], flush=True)
    path = os.path.join(CRATE, "fuzz", "mutants-results.txt")
    lines = {}
    if only and os.path.exists(path):
        # A rerun of some mutants replaces their lines and keeps the others.
        for line in open(path).read().split("\n"):
            if line[:2].strip().isdigit() and line[2:4] == "  ":
                lines[int(line[:2])] = line
    for number, name, target, verdict in results:
        lines[number] = f"{number:2}  {verdict:16}  {target:13}  {name}"
    with open(path, "w") as out:
        out.write(f"Mutation check of the fuzz harness, at most {LIMIT} s per mutant on the saved corpus, one core.\n\n")
        for number in sorted(lines):
            out.write(lines[number] + "\n")
        caught = sum(1 for line in lines.values() if "caught in" in line)
        out.write(f"\n{caught} of {len(lines)} caught.\n")

if __name__ == "__main__":
    main()
