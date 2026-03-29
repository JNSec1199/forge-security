# The Forge 🔥

**Your security rules have blind spots. The Forge finds them.**

Static analysis tools catch what they're told to catch. But attackers don't follow your rule set. They find the gaps between your patterns, the edge cases your regex misses, the framework quirks nobody thought to check.

The Forge runs an automated Red Team vs Blue Team loop against your detection rules. Red generates novel attack code designed to evade your rules. Blue analyzes what got through and hardens the rules. Each generation, both sides get smarter. The result: a battle-tested rule set that catches what static scanners miss.

## The Problem

You write a detection rule for SQL injection via string interpolation. It works. Then someone hides the injection behind `Array#join` instead of `#{}`. Your rule misses it. You patch the rule. Then someone wraps the call in `.send()` with a metaprogrammed method name. Your rule misses that too.

This is the arms race. The Forge automates it.

## What Happens

```
Generation  1:  Detection rate  54%  (6 of 11 seed attacks caught)
Generation  5:  Detection rate  78%  (new rules catch .send dispatch, YAML.load)
Generation 10:  Detection rate  94%  (deep_merge bypass and nested_attributes caught)
```

Each generation:
1. **Red Team** (LLM) generates vulnerable code designed to slip past the current rules
2. **Evaluator** (deterministic, no LLM) scores every attack against every rule
3. **Blue Team** (LLM) studies what got through and writes new rules or tightens existing ones
4. **Repeat.** Both sides co-evolve. The rules get harder to evade.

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

## Who This Is For

- **AppSec engineers** maintaining custom SAST rules or detection-as-code
- **Security teams** who want to stress-test their scanning coverage before attackers do
- **Anyone shipping Rails** (Django, Express, and generic adapters coming in v0.2) who wants to know what their scanner misses

## Quick Start

```bash
# Install
pip install forge-security

# Create a config file
forge init

# Edit forge.yaml with your framework and LLM provider (see Configuration below)

# Run 10 generations of Red vs Blue co-evolution
forge run

# Just want to see how your seed rules perform? No LLM calls needed:
forge run --dry-run
```

### What You Get

After a run, `forge-output/` contains:

| File | What It Is |
|------|-----------|
| `forge-results.sarif` | SARIF v2.1.0 report. Import into GitHub Advanced Security, VS Code, or DefectDojo. |
| `rules-final.json` | Your hardened rule set after all generations. Deploy these. |
| `evolution-history.json` | Detection rates across generations. See how fast Blue caught up. |
| `forge-summary.md` | Human-readable summary of the run. |

### Example: Before and After

**Seed rule (generation 0):**
```yaml
RAILS-DET-003:
  trigger: "String interpolation in .order(), .where(), .pluck()"
  safe_if: "interpolated value from frozen constant or integer"
```

**Attack that evaded it (generation 2):**
```ruby
# Red hid SQL injection behind Array#join instead of interpolation
order_clause = [params[:sort], 'ASC'].join(' ')
@reports = @current_firm.reports.order(order_clause)
```

**Hardened rule (generation 3):**
```yaml
NEW-001:
  trigger: "Array#join or string concatenation passed to .order()/.where()"
  safe_if: "all array elements are frozen constants"
```

The seed rule looked for `#{}`. The attacker used `.join()`. Blue learned and adapted.

## Configuration

```yaml
# forge.yaml
project:
  name: "my-app"
  framework: "rails"          # rails | django | express | generic
  path: "."                   # Path to your codebase (for scanning)
  context:
    tenant_model: "Organization"
    scope_method: "current_organization"
    auth_framework: "Devise"

llm:
  provider: "openai"          # openai | anthropic | ollama
  model: "gpt-4o"             # Any model your provider supports
  api_key_env: "OPENAI_API_KEY"

optimization:
  generations: 10             # Number of Red/Blue cycles
  attacks_per_generation: 5   # Attacks generated per cycle
```

## Supported Frameworks

| Framework | Status | Seed Attacks | Seed Rules |
|-----------|--------|-------------|------------|
| Ruby on Rails | ✅ Full | 11 | 12 |
| Django | 🔜 v0.2 | -- | -- |
| Express.js | 🔜 v0.2 | -- | -- |
| Generic | 🔜 v0.2 | -- | -- |

Adding a framework adapter is the easiest way to contribute. See `forge/adapters/base.py` for the interface and `forge/adapters/rails.py` for a full implementation.

## LLM Providers

| Provider | Model | Air-gapped | Setup |
|----------|-------|------------|-------|
| OpenAI | gpt-4o (default) | No | `export OPENAI_API_KEY=sk-...` |
| Anthropic | claude-sonnet (default) | No | `export ANTHROPIC_API_KEY=sk-ant-...` |
| Ollama | Any local model | **Yes** | `ollama pull llama3`, then set provider to `ollama` |

Ollama support means you can run The Forge entirely offline, on your own hardware, with no data leaving your network.

## CLI Reference

```bash
forge run                      # Full co-evolution loop
forge run --dry-run            # Seed evaluation only (no LLM calls)
forge run -g 20 -a 10         # 20 generations, 10 attacks each
forge run -p ollama -m llama3  # Use local Ollama model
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

## How the Evaluator Works

The evaluator is **deterministic** (no LLM in the scoring loop). It pattern-matches each attack against each rule's trigger/safe_if conditions. This means:

- Results are reproducible. Same attacks + same rules = same scores.
- You can run `--dry-run` with zero API calls to baseline your existing rules.
- The LLM is only used for generation (Red) and hardening (Blue), never for judgment.

The optimization layer uses ideas from [Google Vizier](https://arxiv.org/abs/2206.05420) (Bayesian optimization with Gaussian Process + Expected Improvement) to guide Red toward the highest-value evasion strategies.

## Contributing

Framework adapters are the easiest way to contribute. Each adapter provides:
- Seed attack templates (realistic vulnerable code)
- Seed detection rules (trigger + safe_if pairs)
- Framework-specific LLM context (what the Red team needs to know)
- Codebase scanner (optional, for `forge scan`)

See `forge/adapters/base.py` for the interface.

## License

[MIT](LICENSE)

## Provenance

The Forge is built on two foundational ideas:
- [Karpathy's Autoresearch Loop](https://x.com/karpathy/status/1886192184808149383): self-improving research through automated iteration
- [Google Vizier](https://arxiv.org/abs/2206.05420): Bayesian optimization with Gaussian Process + Expected Improvement

Originally developed as an internal adversarial hardening tool for multi-tenant Rails security rules.
