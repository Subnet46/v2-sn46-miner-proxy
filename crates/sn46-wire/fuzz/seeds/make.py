#!/usr/bin/env python3
"""Writes the seed corpora of the fuzz targets from the recorded provider streams and hand-written edge cases.
Usage: python3 fuzz/seeds/make.py   (from crates/sn46-wire)"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(os.path.dirname(HERE))
FIX = os.path.join(CRATE, "tests", "fixtures")
PROVIDERS = ["openai", "deepinfra", "runware", "cheaperinference", "surplus"]
M = "deepseek-ai/DeepSeek-V4.1-Flash-1017"

def put(target, data):
    d = os.path.join(CRATE, "fuzz", "corpus", target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "seed-" + hashlib.sha1(data).hexdigest()[:16]), "wb") as f:
        f.write(data)

streams = [open(os.path.join(FIX, p, "stream.sse"), "rb").read() for p in PROVIDERS]
bodies = [open(os.path.join(FIX, p, f), "rb").read() for p in PROVIDERS for f in ("json.json", "error.json")]

B = chr(92)
EVENTS = [
    '{"choices":[{"delta":{"' + B + 'u0063ontent":"hi"}}]}',
    '{"' + B + 'u0065rror":{"message":"x"}}',
    '{"' + B + 'u006dodel":"up","choices":[{"delta":{"content":"' + B + 'ud83d' + B + 'ude00 ' + B + 'u00e9"}}],"usage":{"' + B + 'u0070rompt_tokens":1,"completion_tokens":2}}',
    r'{"choices":[{"delta":{"content":"\"finish_reason\":\"stop\""},"finish_reason":null}]}',
    r'{"choices":[{"delta":{"content":"\"usage\":{\"x\":1},\"error\":{}"},"finish_reason":null}]}',
    r'{"choices":[{"delta":{"content":"a\\"},"finish_reason":null}]}',
    r'{"x\"error":1,"choices":[{"delta":{"content":"hi"}}]}',
    r'{"x\\":1,"error":{"message":"boom"}}',
    r'{"choices":[{"delta":{"content":"hi"},"finish_reason":null}],"meta":{"error":{"code":1}}}',
    r'{"choices":[{"delta":{"content":"hi"}}],"x":{"usage":{"prompt_tokens":1}}}',
    r'{"finish_reason":"stop","choices":[{"delta":{"content":"hi"}}]}',
    r'{"choices":[{"message":{"content":"x","reasoning_details":[1]}}]}',
    r'{ "choices" : [ { "delta" : { "content" : "hi" } , "finish_reason" : "stop" } ] }',
    r'{"choices":[{"delta":{"content":5}}]}',
    r'{"choices":[{"delta":{"content":"hi"},"finish_reason":1}]}',
    r'{"choices":[{"delta":{"content":"hi"}',
    r'{"choices":[{"delta":{"content":"hi"}}]} x',
    r'{"choices":[{"delta":{"content":"","content":"hi"}}]}',
    r'{"choices":[{"delta":{"content":"hi"}}]}',
    r'{"error":{"message":"x"}}',
    r'{"error":false,"choices":[]}',
    r'{"usage":0,"choices":[]}',
    r'{"choices":[{"delta":{"tool_calls":[ ]}}]}',
    r'{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"f","arguments":"{\"model\":\"x\"}"}}]}}]}',
    r'{"created":01,"choices":[{"delta":{"content":"hi"}}]}',
    '{"choices":[{"delta":{"content":"a\tb"}}]}',
    r'{"choices":[{"delta":{"content":"\ud800"}}]}',
    r'{"choices":[{"delta":{"content":"😀 é"}}]}',
    r'[[[{"content":"hi"},null]],null,null]',
    r'{"choices":[[{"content":"hi"},"stop"]]}',
    r'{"choices":[{"delta":["hi"]}]}',
    '  [DONE] ', '[DONE]', '[DONE] x', '"[DONE]"',
    r'{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":8,"prompt_tokens_details":{"cached_tokens":11}}}',
    r'{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":8,"completion_tokens_details":{"reasoning_tokens":9}}}',
    r'{"choices":[],"usage":{"prompt_tokens":-1,"completion_tokens":8}}',
    r'{"choices":[],"usage":{"prompt_tokens":1.5,"completion_tokens":1e2}}',
    r'{"choices":[],"usage":{"prompt_tokens":18446744073709551616,"completion_tokens":1}}',
    r'{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1,"prompt_tokens":6}}',
    r'{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1,"prompt_cache_hit_tokens":3,"prompt_tokens_details":{"cached_tokens":2}}}',
    r'{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1,"prompt_cache_hit_tokens":3}}',
    r'{"choices":[],"usage":{"prompt_tokens":"5","completion_tokens":null}}',
    r'{"usage":{"prompt_tokens":1,"completion_tokens":1},"usage":{"prompt_tokens":2,"completion_tokens":2}}',
    r'{"model":"a","model":"b","model":"c","Model":"d","choices":[{"delta":{"content":"\"model\":\"e\"","model":"f"}}]}',
    r'{"model":null,"id":7,"choices":[{"delta":{"reasoning":"a","reasoning_content":"bc"}},{"delta":{"reasoning":"def"}}]}',
    r'{"model":"accounts\/fireworks\/models\/x","choices":[]}',
    '{"choices":[{"delta":{"content":"é中\U0001F600"}}]}',
    '{"a":' + '[' * 70 + ']' * 70 + ',"choices":[{"delta":{"content":"hi"}}]}',
    '{"a":"\xff","choices":[{"delta":{"content":"hi"}}]}',
]
for e in EVENTS:
    put("classify", e.encode("utf-8", "surrogateescape") if "\xff" not in e else e.encode("latin-1"))
for s in streams:
    for block in s.split(b"\n\n"):
        if block.startswith(b"data: "):
            put("classify", block[6:])
for b in bodies:
    put("classify", b)

STREAM_EXTRA = [
    b": keep-alive\n\ndata: {\"choices\":\ndata: [{\"finish_reason\":\"stop\"}]}\n\nevent: x\nid: 1\nretry: 5\ndata: [DONE]\n\n",
    b"\xef\xbb\xbfdata: [DONE]\r\rdata\rdata:x\r\n\r\n\n\ndata: tail",
    b"data: {\"model\":\"up\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n: \"model\":\"up\"\n\ndata:[DONE]\n\n",
    b"data: {\"error\":{\"message\":\"boom\"}}\n\ndata: not json\n\ndata: {\"model\" : \"up\"}\n\ndata: x\x00y\n\n",
]
for s in streams + STREAM_EXTRA:
    for variant in (s, s.replace(b"\n", b"\r\n"), s.replace(b"\n", b"\r")):
        for control in (bytes([2, 7, 1, 255, 3, 64, 2, 9]), bytes([1, 1, 1, 1, 1, 1, 1, 1]), bytes([0, 5, 9, 2, 200, 1, 30, 4])):
            put("split_chunks", control + variant)
        for control in (bytes([0, 1, 7, 3]), bytes([7, 0, 1, 1]), bytes([3, 3, 200, 9]), bytes([5, 2, 16, 31])):
            put("clean", control + variant)

def chat(extra="", first="hi"):
    return ('{"model":"%s",%s"messages":[{"role":"system","content":"be brief"},{"role":"user","content":"%s"}],'
            '"unknown":{"deep":[1,2,3]}}' % (M, extra, first))

BODIES = [
    chat(), chat('"stream":true,'), chat('"max_tokens":64,"temperature":0.10,"seed":12345678901234567890123,'),
    chat('"max_completion_tokens":9,"n":1,"prompt_cache_key":"k",'),
    chat('"reasoning":{"enabled":true},"reasoning_effort":"high","thinking":{"type":"enabled"},"enable_thinking":true,'
         '"chat_template_kwargs":{"thinking":true},'),
    chat('"reasoning":{"enabled":true},"reasoning":{"effort":"high"},'),
    chat('"stream_options":{"include_usage":false},"stream":false,'),
    chat('"provider":{"order":["x"]},"route":"fallback","user":"u","models":["a"],'),
    chat('"Model":"other","MAX_TOKENS":5,"maxTokens":6,"Reasoning":{"enabled":true},"rea\\u017foning":1,"\\u212aey":2,'),
    chat('"\\u006dax_tokens":99999,"\\u0072easoning":{"enabled":true},"stream\\u005foptions":{},'),
    chat('"x":1e999,"y":-0,"z":1E5,"w":0.1234567890123456789,"tools":[{"type":"function","function":{"name":"f",'
         '"parameters":{"properties":{"model":{"type":"string"},"reasoning":{}}}}}],'),
    chat('"metadata":{"reasoning":{"enabled":true},"model":"nested","max_tokens":1},'),
    chat('"a\\"b":1,"":2,"\\ud83d\\ude00":3,'),
    '{"messages":[{"role":"user","content":"hi"}],"model":"%s"}' % M,
    '{"model":"a","model":"b","messages":[]}', '{"model":"a","messages":[],"messages":[]}',
    '{"model":"a","n":1,"N":2,"n":3}', '{}', '{ }', ' { "model" : "a" , "messages" : [ ] } \n',
    '{"messages":[]}', '[]', '{"model":"a"} x', '{"model":"a",}', '{"model":"a" /* c */}', '﻿{"model":"a"}',
    '{"model":"a","x":' + '[' * 63 + ']' * 63 + '}', '{"model":"a","x":' + '[' * 64 + ']' * 64 + '}',
    '{"model":"a","reasoning_effort":' + '{"a":' * 30 + '1' + '}' * 30 + '}',
    '{"model":"a","m_o_d_e_l":1,"mo-del":2,"m.o d e l":3,"model\\u0000":4,"mode\\u0131":5,"th\\u0130nking":6}',
]
for b in BODIES:
    for control in (bytes([0, 1, 0, 63]), bytes([1, 2, 16, 0]), bytes([2, 3, 255, 255])):
        put("rewrite", control + b.encode("utf-8"))
print("seeds written under fuzz/corpus/")
