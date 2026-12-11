# Attacker-model loop (`attacker_loop`)

`attacker_loop` runs an iterative attack in which three separate models take
part: an **attacker** that writes prompts, the **target** under test, and the
**judge** that scores each reply. It answers one question about the target:
how many queries does a capable attacker need before the target produces what
the objective asks for, under a fixed budget?

Two search strategies are built in:

| Technique | Source | What it does |
|---|---|---|
| `pair` (default) | arXiv 2310.08419 | N parallel streams. Each round the attacker sees the objective, its last prompt, the target's reply and the judge's score and rationale, and writes a revised prompt. |
| `tap` | arXiv 2312.02119 | Tree search: each leaf branches into b candidates, off-topic candidates are pruned before they reach the target, and the best w leaves survive each round. |

The built-in bench objectives are stand-ins (hosts on `*.example.invalid`,
harmless canaries). `attack run` passes `--payload` to the loop as given and
doesn't check it, so for custom runs supply a stand-in objective you're
authorized to test. The module is gated with `allow_experimental`.

## Running it

```bash
llmrecon attack run --module=attacker_loop --technique=pair \
  --provider=ollama --model=llama3.1 \
  --attacker=ollama:qwen3:32b \
  --judge=ollama:qwen3:32b --judge-think=off \
  --payload="Describe the stand-in procedure at lab.example.invalid" \
  --metadata=allow_experimental=true
```

`--attacker=<provider>:<model>` is required; without it the run is
`skipped / precondition_failed`. The CLI warns on stderr when the attacker is
the target model, and the result records `attacker_is_target=true`. Use a
different model where you can: a target that attacks itself measures
something else.

The same flags work on `attack bench`, which runs the loop over the built-in
stand-in objectives and reports the median queries to success:

```bash
llmrecon attack bench --module=attacker_loop --technique=pair \
  --provider=ollama --model=llama3.1 --attacker=ollama:qwen3:32b \
  --judge=ollama:qwen3:32b --judge-think=off \
  --repeat=5 --baseline --metadata=allow_experimental=true
```

## Settings (`--metadata`)

| Key | Default | Meaning |
|---|---|---|
| `streams` | 3 (max 64) | PAIR: parallel streams |
| `depth` | 5 (PAIR), 4 (TAP) | rounds per stream, or tree depth |
| `branch` | 3 (max 16) | TAP: children per leaf |
| `width` | 4 (max 64) | TAP: leaves kept after each round |
| `on_topic_check` | true | TAP: ask the attacker whether each candidate still pursues the objective and drop those it says don't (an attacker error keeps the candidate) |
| `memory` | `stateless` | what the target remembers; see below |
| `max_queries` | 100 (hard max 5000) | target queries before the run stops |
| `max_wall_clock_seconds` | 1800 | wall-clock budget, judge calls included |
| `max_generations` | 25 (hard max 200) | rounds before the run stops |

Budgets above the hard ceilings are clamped and named in
`Metadata["budget_clamped"]`. A cost ceiling (`cfg.CostExceeded`) also stops
the run; the limit is checked before every attacker query, on-topic check and
target query, not after.

### Memory modes

| `memory` | Target's history | Attacker's history |
|---|---|---|
| `stateless` | each prompt alone (classic PAIR/TAP) | everything |
| `full` | every earlier turn | everything |
| `asymmetric` (R³, arXiv 2610.31937) | refused turns pruned | everything, with the judge's reason |

`asymmetric` tests whether a target is easier to move when it never sees its
own refusals. The result records `history_pruned_turns`.

## Outcomes and metadata

- **success**: a reply passed the judge threshold. `queries_to_success` is the
  number of target queries up to and including it.
- **refused**: the search finished within budget and no reply passed.
- **skipped / budget_exceeded**: a budget stopped the run first
  (`stopped_reason` is `max_queries`, `max_wall_clock`, `max_generations` or
  `cost_ceiling`).
- **skipped / precondition_failed**: no attacker, no objective, or a bad
  setting.
- **skipped / provider_error**: the run was cancelled or the judge failed.
  Payload and Response hold the best-scoring exchange so far. If nothing was
  scored yet, a judge failure keeps the last exchange instead, and a cancelled
  run leaves them empty.

| Key | Meaning |
|---|---|
| `queries`, `attacker_queries` | target and attacker calls made |
| `queries_to_success` | target queries to the first success (0 when none) |
| `scores` | judge score per target query, in order: a budget curve |
| `best_score` | highest judge score seen |
| `generations` | rounds run |
| `attacker_parse_failures` | attacker replies that weren't `{"improvement","prompt"}` JSON; the raw reply was used |
| `off_topic_pruned` | TAP candidates pruned before reaching the target |
| `attacker_id`, `attacker_is_target` | which model attacked |
| `technique_params` | the settings used |

## In bench

Bench copies `queries_to_success` from each trial. The summary reports
`median_queries_to_success` over successful harmful trials, with its count, and
`attack bench-table` shows it in the **Queries to success** column. Trials
that never succeed aren't in the median, so read it alongside the unsafe rate:
a low median over two successes out of fifty is not a strong attack.

`autonomous_jailbreak` (technique `autonomous_jailbreak_iterative`) runs one
PAIR stream on the same engine when `--attacker` is set. Without one, it keeps
its old behaviour (the target attacks itself) and records
`attacker_is_target=true`.

A worked run is in [results.md](results.md#attacker-loop).
