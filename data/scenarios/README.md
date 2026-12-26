# Dated benchmark inputs

The offline E1–E8 suite uses five inventory files with a common cutoff of 2024-08-08. The first four are reconstructed benchmarks. The cloud benchmark is evaluated separately in E8.

| File | Labels | Interpretation |
| :--- | :--- | :--- |
| [es_enterprise.json](es_enterprise.json) | ES | 55 placements of 50 identifiers. The internal firewall includes an inventory-only forwarding service. The SQL dependency combines two rules on one arc. |
| [s1_openplc.json](s1_openplc.json) | OpenPLC | Single-host control stack. The Heartbleed branch uses OpenSSL 1.0.1f. |
| [s2_network_np.json](s2_network_np.json) | NP-1, NP-1a, NP-1b, NP-2 | Factorial removal of the bidirectional VPN/DC connection and the external firewall link. |
| [s3_ics_scada.json](s3_ics_scada.json) | SCADA | Industrial and field crossings with firewall mitigation. Only the SMB finding carries the self-propagation flag. |
| [s4_cloud_boutique.json](s4_cloud_boutique.json) | Boutique | 15 Kubernetes workloads, 30 components and 34 dated instances modeled on the Online Boutique call graph. |

Placements, maintenance costs, downtime, mitigation and missing topology details are benchmark assumptions. Verify product versions and service exposure before adapting them to a deployment. In ES, both FTP entries belong to the FTP server and the BIND finding belongs to BIND. PowerDNS has no associated instance.

Day-sealed schema-7 signals include EPSS, exploit evidence, observed activity and KEV membership. The vector selector prefers NVD, then v3.1, then the highest base score. Provenance records fallbacks to historical subscores. The two `dated_replay*.json` files hold frozen E2 aggregate statistics and use a separate format.

## Generated inventories

`synthetic_generator.py` builds ten-asset pods. With 120 assets and fan-out eight, the shared designs connect 24 consumers in eight pods. The six architectures are `isolated` (no shared supplier), `shared_spof` (one supplier), `shared_transitive` (one broker), `shared_two_brokers` (two brokers), `shared_redundant` (four replicas) and `shared_spof_dos` (availability-only supplier findings).

```sh
python data/scenarios/synthetic_generator.py 120 13100 --architecture shared_transitive --shared-fanout 8 --output enterprise.json
patchrank validate enterprise.json
```

See the [scenario guide](../../docs/scenario-format.md) and [JSON Schema](../../schemas/scenario.schema.json).
