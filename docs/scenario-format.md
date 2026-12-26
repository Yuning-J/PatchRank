# Building a dated inventory

Start with [the three-asset enclave](../examples/minimal_enclave.json). Validate the document against the [Draft 2020-12 schema](../schemas/scenario.schema.json), then run `patchrank validate examples/minimal_enclave.json` to check graph references and dates. Python callers can pass a path or dictionary to `validate_scenario` and reuse the returned snapshot.

## Inventory and time

Give the snapshot a nonempty `id`, a calendar date `snapshot_date` in YYYY-MM-DD form and a `provenance` description. Arrays are required even when there are no findings, dependencies or links.

| Collection | Contract |
| :--- | :--- |
| `hosts` | Unique host identifiers. Each host owns at least one asset. |
| `assets` | Unique `id`, display `name`, owning `host`, `zone` and integer `biz_level` from 1 to 6. Reserve `EXT` for the outside world. |
| `components` | Each asset has at least one component. Supply `id`, `asset`, `product`, `version`, positive integer `cost` and nonnegative `downtime_hours`. |
| `vulnerabilities` | One instance per component and CVE. Give each placement a unique `id` and specify its matching `asset`, `component` and `cve`. Synthetic identifiers are allowed. |

For each instance supply `av` (N, A, L or P), `cvss` (0 to 10), `impact` (0 to 6.1), `exploitability` (0 to 3.9 or null), `scope_changed`, `propagating_malware`, `signal_date` and `provenance`. Optional fields include `reported_products`, `cvss_vector` and `cvss_vector_date`. Both dated observations must be on or before the snapshot. Keep the original evidence cutoff when reusing a historical placement.

Use `null` for unavailable `epss`, `exploit_exists`, `active_exploitation` or `kev`. Zero is an observed probability and false is a negative observation. VulRG-EL renormalizes the weights over available exploitability, EPSS and exploit evidence. Active exploitation and KEV are separate inputs for the two-tier rule.

## Which way do the arrows point?

A dependency records **dependent → prerequisite**. The API depends on the database in this example.

```json
{"dependent":"api.service","prerequisite":"db.service","rules":["DR"],"mitigation":0.9}
```

Service disruption travels in reverse, from the database to the API. Use one record per pair. The maximum rule transfer is 0.75 for ER and NR and 0.50 for IR, DR, SR and SCR. Multiply by `mitigation` in (0, 1]. For a set of interchangeable providers give each incoming prerequisite the same nonempty `redundancy_group` for that consumer. The default simulator requires all replicas to fail. The planner uses a configurable transfer multiplier for grouped edges.

A communication link records **source → target**. Both endpoints are asset IDs except that `EXT` can be a source. List the targets of all EXT links exactly once in `external_entries`. Specify `access` and `mitigation` in [0, 1] and a background `baseline` in [0.01, 0.15].

* `exposed_components` restricts a link to listed components on the destination. An absent or empty list exposes all components there.
* `forwarding: true` permits transit through a relay. A route ending at the relay still uses terminal exposure.
* `foothold` belongs to an instance. Only network or adjacent findings can provide remote access. A false annotation excludes it, and a pure availability vector cannot grant a foothold. A missing annotation uses the vector and access rules.

Optional `variants` map a name to an object with `remove_links`, an array of existing [source, target] pairs. The loader validates the base entry list before removing links. Select an intervention with `load_scenario(path, variant="NP-1a")`.

## Actions and units

In `instance` mode each finding costs one unit. In `bundle` mode one component upgrade covers all findings on that component at its declared cost. Components with no findings create no actions. Downtime is descriptive. An integer budget sets a cost ceiling. A fraction is multiplied by inventory cost and rounded to the nearest integer with ties to even.

The system index mixes local risk with scaled network exposure. Raw network exposure in a risk state has a different scale from the network contribution on an action card. The three weighted reductions on each card sum to its total. A portfolio recomputes those values after each action.

## Comparing cascade horizons

`horizon_decomposition` holds component centralities and asset criticalities fixed. The fixed-scale result measures only the extra downstream loss removed by the selected patches. Renormalization also changes the baseline multiplier on network reduction.

For each source component, `deep_destinations` lists every other component reached by at least one simple directed path with more than `short_hops` and at most `full_hops` edges. Each destination counts once, even when a shorter path also reaches it. Enumerating these paths can take exponential time at large horizons.

Let `cap = rho_max ** (short_hops + 1)`. Proposition 5's `prop5_coarse_bound` multiplies the sum of destination weights (centrality times the asset factor) by this cap. The `prop5_tight_bound` instead sums each weight times `max(0, cap - Q_short)`, where `Q_short` is the best transfer within the short horizon or zero if unreachable. Both bound the component's unscaled cascade increment.

For compatibility, `shortest_hop_bound` covers only newly reachable targets and `component_upper_bound` adds the measured improvement for previously reachable targets. Two edges of weight 0.7 transmit 0.49, exceeding a direct edge of weight 0.4. In this triangle the shortest-hop bound is zero, while the tight bound includes the weighted improvement of 0.09. Count broker depth from the service itself. Its operating system can add another hop.
