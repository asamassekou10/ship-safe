# LLM providers

Scanning needs no API key. These are used only for the AI-backed modes.

Works with any provider — auto-detected from environment variables. Use `--provider <name>` to override.

Anthropic · OpenAI · Google · DeepSeek · Kimi K3 / Moonshot · Groq · Together · Mistral · xAI · Perplexity · Ollama · LM Studio · any OpenAI-compatible endpoint

Requests to Perplexity carry an `X-Pplx-Integration: ship-safe` header, which tells Perplexity the request came from Ship Safe. No other provider receives it.

Kimi defaults to `kimi-k3` through `MOONSHOT_API_KEY` or `KIMI_API_KEY`. Use `--provider kimi --model kimi-k3` for long-context GPT-Red and deep-analysis runs.

For Kimi K3-specific long-context red teaming:

```bash
npx ship-safe@latest red-team . --gpt-red --provider kimi --model kimi-k3 --k3-long-context
```

Ship Safe also checks Kimi K3 / OpenAI-compatible tool-call implementations for dynamic tool loading from prompt context, missing tool allowlists, forced tool calls on untrusted input, and replayed tool results without the original assistant tool-call message.

No API key required for core scanning. AI classification and `red-team --gpt-red` use your configured provider when available, with deterministic offline fallback for GPT-Red checks.
