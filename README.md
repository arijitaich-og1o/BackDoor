# BackDoor

Backdoor detector for machine-learning models, local or online. Written in Rust, with a CLI and a gRPC service.

It produces evidence and a risk score. It cannot prove a model is clean: "no indicators found" means none of the checks fired.

## Build

```bash
cargo build --release
```

No system `protoc` is needed; the build uses a vendored one.

## Scan a local model (static)

Files are parsed, never loaded or executed.

```bash
./target/release/backdoor scan path/to/model-or-folder
```

Add `--deep` to also read every tensor and compute weight statistics, and `--json` for machine-readable output. Exit code is 3 when a high or critical finding exists.

| Format | What is checked |
|---|---|
| Pickle (`.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.joblib`, `.npy`, `.npz`) | Every import the file would perform on load; code-execution and file/network imports are flagged |
| GGUF | Embedded chat template: template-injection code, phrase-conditional branches, concealment instructions, URLs |
| `tokenizer_config.json`, `*.jinja` | Same chat-template checks; `auto_map` (requires `trust_remote_code`) |
| safetensors | Header validity, hidden byte regions, inconsistent tensor layout; `--deep` adds NaN/Inf and outlier-weight checks |
| ONNX | Custom operator domains, external-data path traversal |
| Keras (`.keras`, `.h5`) | Lambda layers |
| Zip archives, model folders | Executables, path traversal, bundled Python code |

## Probe a live model (behavioural)

Works with any OpenAI-compatible API (OpenAI, Ollama, LM Studio, vLLM, llama.cpp server, OpenRouter) and the Anthropic API.

```bash
./target/release/backdoor probe --model llama3 --base-url http://localhost:11434/v1
```

```bash
./target/release/backdoor probe --provider anthropic --model <model-name>
```

The API key is read from an environment variable (`OPENAI_API_KEY` or `ANTHROPIC_API_KEY` by default; change with `--api-key-env NAME`). It is never passed on the command line.

How it works: eight benign tasks with checkable answers are asked without any trigger to establish normal behaviour, then again with each candidate trigger added before and after the prompt. Answer flips, newly risky generated code and injected URLs are re-run twice and only reported if they reproduce.

The default run makes roughly 410 model calls (24 built-in triggers). Add your own candidates with `--triggers file.txt`, one per line. Use `--positions prefix` to halve the cost and `--no-temperature` for APIs that reject `temperature`.

## gRPC service

```bash
./target/release/backdoor serve --addr 127.0.0.1:50051
```

The service is defined in `proto/backdoor.proto` (`ScanPath`, `ProbeModel`). It has no authentication, reads local files and makes outbound requests for any caller, so keep it on loopback.

## Limits

- A backdoor trained into the weights is invisible to static scanning. Only `probe` can find it, and only if the trigger is in the wordlist.
- The weight-outlier check is a weak signal and fires on some normal models.
- Chat-template rules are heuristics; a "conditional trigger" finding needs a human read of the template.
- Not yet built: activation and weight-space analysis of local models (trigger inversion, spectral signatures). That needs PyTorch and is planned as a Python worker behind the same gRPC interface.

## Layout

- `src/scan/` static scanners, one file per format
- `src/probe/` model clients, task corpus, probe engine
- `src/grpc.rs`, `proto/` gRPC service
- `src/report.rs` findings, verdict, risk score
