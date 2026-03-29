# The Forge 🔥

**Adversarial co-evolution security scanner.**

Red generates attacks. Blue hardens rules. Your codebase gets stronger.

The Forge runs an automated Red Team vs Blue Team loop against your web application's
security rules. Each generation, Red crafts novel attack code designed to evade your
detection rules, then Blue analyzes what got through and hardens the rules. The result:
a battle-tested rule set that catches what static scanners miss.

Built on ideas from [Karpathy's Autoresearch Loop](https://x.com/karpathy/status/1886192184808149383)
and [Google Vizier](https://arxiv.org/abs/2206.05420) (Bayesian optimization with GP+EI).

## Quick Start

```bash
# Install
pip install forge-security

# Create config
forge init

# Edit forge.yaml with your framework + LLM provider

# Run co-evolution (10 generations)
forge run

# Dry run — evaluate seed attacks only, no LLM calls
forge run --dry-run
```

## How It Works

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│   Red Team   │────▶│   Evaluator  │────▶│  Blue Team   │
│  (LLM + Seed)│     │  (L0 Rules)  │     │ (LLM Harden) │
└──────┬───────┘     └──────────────┘     └──────┬───────┘
       │                                          │
       │         ┌──────────────────┐             │
       └─────────│  Rule Set v(n+1) │◀────────────┘
                 └──────────────────┘
                         │
                    SARIF Output
```

1. **Seed** — Load framework-specific attack templates and detection rules
2. **Red** — LLM generates novel vulnerable code designed to evade current rules
3. **Evaluate** — Deterministic L0 evaluator scores each attack against the rule set
4. **Blue** — LLM analyzes evasions and generates new/improved rules
5. **Repeat** — Each generation makes both sides stronger
6. **Output** — SARIF report for GitHub Advanced Security, VS Code, DefectDojo

## Supported Frameworks

| Framework | Status | Attacks | Rules |
|-----------|--------|---------|-------|
| Ruby on Rails | ✅ Full | 11 seed | 12 seed |
| Django | 🔜 Stub | — | — |
| Express.js | 🔜 Stub | — | — |
| Generic | 🔜 Stub | — | — |

## LLM Providers

| Provider | Model | Air-gapped |
|----------|-------|------------|
| OpenAI | gpt-4o (default) | No |
| Anthropic | claude-sonnet (default) | No |
| Ollama | Any local model | **Yes** |

## Configuration

```yaml
# forge.yaml
project:
  name: "my-app"
  framework: "rails"
  context:
    tenant_model: "Organization"
    scope_method: "current_organization"

llm:
  provider: "openai"        # openai | anthropic | ollama
  model: "gpt-4o"
  api_key_env: "OPENAI_API_KEY"

optimization:
  generations: 10
  attacks_per_generation: 5
```

## CLI Commands

```bash
forge run                      # Full co-evolution loop
forge run --dry-run            # Seed evaluation only (no LLM)
forge run -g 20 -a 10         # 20 generations, 10 attacks each
forge run -p ollama -m llama3  # Use local Ollama
forge scan /path/to/app        # Scan codebase for seed intelligence
forge rules                    # List built-in detection rules
forge rules -f django          # List rules for a specific framework
forge init                     # Create forge.yaml template
```

## Docker

```bash
docker build -t forge .
docker run -v $(pwd)/forge.yaml:/forge/config/forge.yaml \
           -v $(pwd)/output:/forge/output \
           -e OPENAI_API_KEY=$OPENAI_API_KEY \
           forge
```

## Output

The Forge produces:

- **SARIF v2.1.0** — Standard format for GitHub Advanced Security, VS Code, DefectDojo
- **rules-final.json** — Hardened rule set after all generations
- **evolution-history.json** — Detection rates across generations
- **forge-summary.md** — Human-readable summary

## Contributing

Framework adapters are the easiest way to contribute. See `forge/adapters/base.py`
for the interface, and `forge/adapters/rails.py` for a full implementation.

## License

MIT

## Provenance

The Forge is built on two foundational ideas:
- **Karpathy's Autoresearch Loop** — Self-improving research through automated iteration
- **Google Vizier** — Bayesian optimization with Gaussian Process + Expected Improvement

Originally developed as an internal tool at [8am](https://8am.com) for adversarial
hardening of multi-tenant Rails security rules.
