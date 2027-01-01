# Empirical audit

The locked protocol specifies hypotheses and multiplicity control. It gives no pass thresholds. The decisions below use a two-sided 5% family level for primary tests and descriptive comparisons for the remaining questions.

Each pair reports critical compromise / business loss. Lower residuals are better. Residual tables use ratios of cohort means except for the sensitivity sweep. The data files also give means of system ratios over positive baselines. N/A marks an infeasible checkpoint or an undefined ratio. The area uses all 21 points, including the unpatched origin.

## ES and NP walkthrough

ES contains 55 instances and 22 component actions, including 17 multi-instance actions. The maximum closure residual is 6.66e-16. BIND ranks 3 with the annotated foothold, 18 without it and 11 under remote delivery weighting.

The 1485 pairs include 1476 additive, 5 subadditive and 4 superadditive combinations.

| Decision | Ranks | Gain | M2 compromise / loss | M3 compromise / loss |
| :--: | :--: | :--: | :--: | :--: |
| top2 | 1, 2 | 0.2976 | 0.2769 / 17.4870 | 0.1194 / 3.8630 |
| direct_b2 | 6, 11 | 0.9552 | 0.1363 / 13.5093 | 0.0210 / 1.3540 |
| rolling_b1_b2 | 1, 2 | 0.2976 | 0.2769 / 17.4870 | 0.1194 / 3.8630 |

| Topology | Aligned index | Own scale |
| :--: | :--: | :--: |
| NP-1 | 2.0821 | 2.0821 |
| NP-1a | 1.9169 | 1.9499 |
| NP-1b | 1.8382 | 1.8511 |
| NP-2 | 1.6090 | 1.6590 |

## R1 and R2. Comparative residuals

VulRG uses Pure-EPSS, exposure-conditioned local weights, connected scaling, and business criticality. M1 uses 2,000 shared CVE trials. Only the KEV-prefix supplement exposes known KEV. Primary M2 uses exact path unions with CVSS probabilities. Homer hardening evaluates its own critical objective on M2 with EPSS. M3 uses 5,000 common trials. The synthetic fleet assignments do not establish enterprise incidence.

| Inventory | Mode | Model | 5% | 10% | 20% | Area |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | bundle | M2_cvss | 0.5157 / 0.5746 | 0.2805 / 0.3412 | 0.1195 / 0.1601 | 0.0973 / 0.1174 |
| Enterprise-120 | bundle | M2_epss | 0.2630 / 0.2735 | 0.1188 / 0.1058 | 0.0512 / 0.0254 | 0.0680 / 0.0492 |
| Enterprise-120 | bundle | M3 | 0.2359 / 0.2478 | 0.0978 / 0.1003 | 0.0359 / 0.0350 | 0.0547 / 0.0533 |
| Enterprise-120 | instance | M2_cvss | 0.6712 / 0.7198 | 0.4447 / 0.5140 | 0.2210 / 0.2674 | 0.1465 / 0.1670 |
| Enterprise-120 | instance | M2_epss | 0.4079 / 0.4916 | 0.1772 / 0.2017 | 0.0698 / 0.0452 | 0.0815 / 0.0705 |
| Enterprise-120 | instance | M3 | 0.3985 / 0.4740 | 0.1641 / 0.1721 | 0.0574 / 0.0561 | 0.0715 / 0.0753 |
| Realized-120 | instance | M1_all_0.0 | 0.4805 / 0.3528 | 0.2689 / 0.2125 | 0.0566 / 0.0510 | 0.0910 / 0.0640 |
| Realized-120 | instance | M1_all_0.002 | 0.4888 / 0.3637 | 0.2802 / 0.2238 | 0.0655 / 0.0604 | 0.0938 / 0.0673 |
| Realized-120 | instance | M1_new_0.0 | 0.9725 / 0.8223 | 0.9291 / 0.6287 | 0.8554 / 0.3875 | 0.7928 / 0.1803 |
| Realized-120 | instance | M1_new_0.002 | 0.9627 / 0.8359 | 0.8890 / 0.6752 | 0.6886 / 0.4320 | 0.5708 / 0.1977 |
| Realized-120 (1-Broker) | instance | M1_all_0.0 | 0.4664 / 0.3289 | 0.2643 / 0.1738 | 0.0589 / 0.0404 | 0.0904 / 0.0586 |
| Realized-120 (1-Broker) | instance | M1_all_0.002 | 0.4752 / 0.3403 | 0.2756 / 0.1855 | 0.0675 / 0.0495 | 0.0932 / 0.0620 |
| Realized-120 (1-Broker) | instance | M1_new_0.0 | 0.9709 / 0.7957 | 0.9276 / 0.5476 | 0.8488 / 0.2550 | 0.7920 / 0.1475 |
| Realized-120 (1-Broker) | instance | M1_new_0.002 | 0.9610 / 0.8124 | 0.8856 / 0.6071 | 0.6799 / 0.3321 | 0.5687 / 0.1719 |

### External outcome coverage

Each quarter combines backlog with fresh disclosures across 20 topology seeds and three placements. The following counts precede placement. New KEV excludes records known at cutoff.

| Quarter | Matched | Fresh | Known KEV | New KEV | All KEV |
| :--: | :--: | :--: | :--: | :--: | :--: |
| 2023-Q1 | 4313 | 767 | 161 | 4 | 165 |
| 2023-Q2 | 4513 | 782 | 169 | 3 | 172 |
| 2023-Q3 | 4718 | 761 | 174 | 4 | 178 |
| 2023-Q4 | 4909 | 780 | 180 | 6 | 186 |
| 2024-Q1 | 5102 | 787 | 188 | 5 | 193 |
| 2024-Q2 | 5271 | 745 | 198 | 7 | 205 |
| 2024-Q3 | 5482 | 746 | 212 | 7 | 219 |
| 2024-Q4 | 5709 | 769 | 236 | 6 | 242 |
| 2025-Q1 | 5992 | 832 | 249 | 5 | 254 |
| 2025-Q2 | 6292 | 936 | 275 | 6 | 281 |
| 2025-Q3 | 6489 | 910 | 286 | 7 | 293 |
| 2025-Q4 | 6769 | 974 | 288 | 7 | 295 |

| Design | Slice | Systems | With positive CVEs | Unique positive CVEs | Valid loss draws |
| :--: | :--: | :--: | :--: | :--: | :--: |
| isolated | M1_all_0.0 | 720 | 720 | 282 | 10000 |
| isolated | M1_all_0.002 | 720 | 720 | 282 | 10000 |
| isolated | M1_new_0.0 | 720 | 190 | 25 | 9975 |
| isolated | M1_new_0.002 | 720 | 190 | 25 | 10000 |
| shared_transitive | M1_all_0.0 | 720 | 720 | 282 | 10000 |
| shared_transitive | M1_all_0.002 | 720 | 720 | 282 | 10000 |
| shared_transitive | M1_new_0.0 | 720 | 190 | 25 | 9903 |
| shared_transitive | M1_new_0.002 | 720 | 190 | 25 | 10000 |

### Primary paired tests

Each cell counts significantly lower / indistinguishable / significantly higher residuals against four sequential comparators on two endpoints. Holm correction is separate for each inventory, model, action mode and budget. Intervals and p-values use 10,000 paired seed resamples. M1 shares seed weights across quarters and adds centered Poisson weights on global CVE influences.

| Inventory | Mode | Model | 10% | 20% |
| :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | bundle | M2_cvss | 5 / 1 / 2 | 5 / 1 / 2 |
| Enterprise-120 | bundle | M2_epss | 5 / 1 / 2 | 5 / 1 / 2 |
| Enterprise-120 | bundle | M3 | 5 / 2 / 1 | 5 / 1 / 2 |
| Enterprise-120 | instance | M2_cvss | 3 / 4 / 1 | 6 / 0 / 2 |
| Enterprise-120 | instance | M2_epss | 5 / 1 / 2 | 5 / 1 / 2 |
| Enterprise-120 | instance | M3 | 5 / 2 / 1 | 6 / 0 / 2 |
| Realized-120 | instance | M1_new_0.002 | 0 / 7 / 1 | 2 / 5 / 1 |
| Realized-120 (1-Broker) | instance | M1_new_0.002 | 1 / 6 / 1 | 1 / 6 / 1 |

R1 found 64 significant advantages, 25 significant disadvantages and 39 inconclusive contrasts across the listed families. These counts include correlated sensitivity slices.

### Instance comparisons at 20% expenditure

Each estimate is the residual for VulRG minus the comparator, followed by its 95% interval and adjusted p-value. Negative differences favor VulRG.

| Model | Comparator | Compromise | Loss |
| :--: | :--: | :--: | :--: |
| M2_cvss | EPSS-Reachability-Seq | -0.0622 [-0.0752, -0.0493] p=0.0008 | -0.0444 [-0.0567, -0.0322] p=0.0008 |
| M2_cvss | AttackGraph-Only-Seq | 0.1005 [0.0846, 0.1167] p=0.0008 | -0.0386 [-0.0543, -0.0239] p=0.0008 |
| M2_cvss | DepGraph-Only-Seq | -0.1027 [-0.1270, -0.0781] p=0.0008 | -0.0585 [-0.0735, -0.0442] p=0.0008 |
| M2_cvss | Homer-Hardening-Seq | 0.1662 [0.1442, 0.1888] p=0.0008 | -0.0536 [-0.0712, -0.0360] p=0.0008 |
| M3 | EPSS-Reachability-Seq | -0.0233 [-0.0289, -0.0180] p=0.0008 | -0.0119 [-0.0174, -0.0069] p=0.0008 |
| M3 | AttackGraph-Only-Seq | 0.0321 [0.0277, 0.0370] p=0.0008 | -0.0469 [-0.0562, -0.0385] p=0.0008 |
| M3 | DepGraph-Only-Seq | -0.0448 [-0.0532, -0.0353] p=0.0008 | -0.0300 [-0.0342, -0.0254] p=0.0008 |
| M3 | Homer-Hardening-Seq | 0.0453 [0.0402, 0.0508] p=0.0008 | -0.1044 [-0.1154, -0.0941] p=0.0008 |
| M1_new_0.002 | EPSS-Reachability-Seq | -0.0223 [-0.0467, 0.0035] p=0.4325 | 0.0593 [-0.0510, 0.1807] p=1.0000 |
| M1_new_0.002 | AttackGraph-Only-Seq | -0.0115 [-0.0551, 0.0265] p=1.0000 | -0.1890 [-0.3080, -0.0619] p=0.0096 |
| M1_new_0.002 | DepGraph-Only-Seq | -0.0605 [-0.0819, -0.0410] p=0.0008 | 0.0087 [-0.0254, 0.0393] p=1.0000 |
| M1_new_0.002 | Homer-Hardening-Seq | 0.1684 [0.0957, 0.2529] p=0.0008 | 0.0040 [-0.1353, 0.1448] p=1.0000 |
| M1_new_0.002 | EPSS-Reachability-Seq | -0.0310 [-0.0585, -0.0006] p=0.1705 | -0.0926 [-0.2606, 0.1472] p=1.0000 |
| M1_new_0.002 | AttackGraph-Only-Seq | -0.0201 [-0.0724, 0.0241] p=1.0000 | -0.2722 [-0.4966, -0.0128] p=0.1494 |
| M1_new_0.002 | DepGraph-Only-Seq | -0.0618 [-0.0834, -0.0416] p=0.0008 | 0.0040 [-0.0240, 0.0262] p=1.0000 |
| M1_new_0.002 | Homer-Hardening-Seq | 0.1597 [0.0913, 0.2372] p=0.0008 | -0.0040 [-0.1073, 0.0796] p=1.0000 |

| Inventory | Mode | Model | Best compromise at 20% | Best loss at 20% | Static area | Index oracle area |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | bundle | M2_cvss | Homer-Hardening-Seq | Oracle-Index | 0.0966 / 0.1227 | 0.0972 / 0.1174 |
| Enterprise-120 | bundle | M3 | Homer-Hardening-Seq | Oracle-Index | 0.0533 / 0.0568 | 0.0548 / 0.0532 |
| Enterprise-120 | instance | M2_cvss | Homer-Hardening-Seq | VulRG | 0.1491 / 0.1759 | 0.1465 / 0.1670 |
| Enterprise-120 | instance | M3 | Homer-Hardening-Seq | VulRG | 0.0745 / 0.0845 | 0.0715 / 0.0752 |
| Realized-120 | instance | M1_new_0.002 | Homer-Hardening-Seq | floor=0.0 | 0.5731 / 0.1992 | 0.5708 / 0.1977 |
| Realized-120 (1-Broker) | instance | M1_new_0.002 | Homer-Hardening-Seq | floor=0.0 | 0.5713 / 0.1738 | 0.5687 / 0.1719 |

R2 found lower area than the static index in 10 of 12 focal comparisons. The index oracle optimizes each budget independently. The small-system outcome oracle minimizes loss first, then compromise. M3 uses independent planning trials for that oracle.

### Individual cases

| Case | Mode | Model | 5% | 10% | 20% | Area | Outcome oracle area |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Boutique | bundle | M2_cvss | 1.0000 / 0.9119 | 1.0000 / 0.8579 | 1.0000 / 0.8240 | 0.4888 / 0.4594 | N/A / N/A |
| Boutique | bundle | M3 | 1.0000 / 0.6860 | 1.0000 / 0.6537 | 1.0000 / 0.4705 | 0.5686 / 0.2762 | N/A / N/A |
| Boutique | instance | M2_cvss | 1.0000 / 0.9664 | 1.0000 / 0.8782 | 1.0000 / 0.7825 | 0.5857 / 0.4460 | N/A / N/A |
| Boutique | instance | M3 | 1.0000 / 0.8344 | 1.0000 / 0.5044 | 1.0000 / 0.3976 | 0.6506 / 0.2002 | N/A / N/A |
| ES | bundle | M2_cvss | 1.0000 / 0.9846 | 0.4922 / 0.7279 | 0.0635 / 0.0770 | 0.1357 / 0.1429 | N/A / N/A |
| ES | bundle | M3 | 1.0000 / 0.9704 | 0.1750 / 0.3234 | 0.0250 / 0.0541 | 0.0967 / 0.1053 | N/A / N/A |
| ES | instance | M2_cvss | 0.4922 / 0.7586 | 0.0635 / 0.3694 | 0.0025 / 0.3154 | 0.0550 / 0.1552 | N/A / N/A |
| ES | instance | M3 | 0.1750 / 0.3287 | 0.0250 / 0.1795 | 0.0033 / 0.1683 | 0.0379 / 0.0799 | N/A / N/A |
| NP-1 | bundle | M2_cvss | N/A | N/A | 0.6211 / 0.6347 | 0.4799 / 0.3862 | 0.2684 / 0.2848 |
| NP-1 | bundle | M3 | N/A | N/A | 0.6072 / 0.5070 | 0.4679 / 0.3289 | 0.2502 / 0.2368 |
| NP-1 | instance | M2_cvss | N/A | 0.9993 / 0.9978 | 0.9986 / 0.9956 | 0.5340 / 0.5241 | 0.2554 / 0.2990 |
| NP-1 | instance | M3 | N/A | 0.6741 / 0.5891 | 0.4597 / 0.4537 | 0.2919 / 0.2680 | 0.2124 / 0.2173 |
| NP-1a | bundle | M2_cvss | N/A | N/A | 0.7667 / 0.6941 | 0.5511 / 0.3990 | 0.1911 / 0.2615 |
| NP-1a | bundle | M3 | N/A | N/A | 0.7886 / 0.5982 | 0.5678 / 0.3614 | 0.2426 / 0.2463 |
| NP-1a | instance | M2_cvss | N/A | 0.9985 / 0.9970 | 0.9980 / 0.9945 | 0.4700 / 0.4983 | 0.1942 / 0.2591 |
| NP-1a | instance | M3 | N/A | 0.6544 / 0.7989 | 0.5350 / 0.5012 | 0.2909 / 0.2928 | 0.1723 / 0.2204 |
| NP-1b | bundle | M2_cvss | N/A | N/A | 0.6888 / 0.5962 | 0.4988 / 0.3596 | 0.2759 / 0.2503 |
| NP-1b | bundle | M3 | N/A | N/A | 0.6674 / 0.5416 | 0.4999 / 0.3424 | 0.2372 / 0.2344 |
| NP-1b | instance | M2_cvss | N/A | 0.9992 / 0.9971 | 0.9981 / 0.9942 | 0.5324 / 0.4932 | 0.2565 / 0.2734 |
| NP-1b | instance | M3 | N/A | 0.7229 / 0.6166 | 0.4881 / 0.4650 | 0.3040 / 0.2573 | 0.2274 / 0.2122 |
| NP-2 | bundle | M2_cvss | N/A | N/A | 0.8449 / 0.6577 | 0.5739 / 0.3749 | 0.1946 / 0.2330 |
| NP-2 | bundle | M3 | N/A | N/A | 0.8528 / 0.6333 | 0.6011 / 0.3762 | 0.1847 / 0.2339 |
| NP-2 | instance | M2_cvss | N/A | 0.9983 / 0.9962 | 0.9978 / 0.9930 | 0.4807 / 0.4728 | 0.1941 / 0.2386 |
| NP-2 | instance | M3 | N/A | 0.6521 / 0.7776 | 0.5741 / 0.5110 | 0.3120 / 0.2698 | 0.1796 / 0.2095 |
| SCADA | bundle | M2_cvss | N/A | N/A | 0.0638 / 0.4541 | 0.1354 / 0.1925 | 0.1376 / 0.1742 |
| SCADA | bundle | M3 | N/A | N/A | 0.0411 / 0.5957 | 0.1310 / 0.2128 | 0.1896 / 0.1797 |
| SCADA | instance | M2_cvss | N/A | 0.6555 / 0.5937 | 0.0542 / 0.0354 | 0.1493 / 0.1394 | 0.1493 / 0.1394 |
| SCADA | instance | M3 | N/A | 0.6203 / 0.5360 | 0.0253 / 0.0111 | 0.1396 / 0.1298 | 0.1396 / 0.1298 |

OpenPLC appears only in the supplement block of the baseline results.

## R3. Planner decomposition

The pair and beam columns average the change in area from enabling each switch across the two states of the other switch. Negative values indicate improvement.

| Inventory | Mode | Model | Greedy | Pair + beam | m-way + beam | Pair | Beam | Interaction |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | bundle | M2_cvss | 0.0971 / 0.1170 | 0.0973 / 0.1174 | 0.0973 / 0.1174 | 0.0000 / 0.0001 | 0.0002 / 0.0002 | 0.0000 / 0.0001 |
| Enterprise-120 | bundle | M3 | 0.0545 / 0.0536 | 0.0547 / 0.0533 | 0.0547 / 0.0533 | -0.0000 / -0.0000 | 0.0002 / -0.0002 | 0.0000 / 0.0000 |
| Enterprise-120 | instance | M2_cvss | 0.1480 / 0.1690 | 0.1465 / 0.1670 | 0.1465 / 0.1670 | -0.0012 / -0.0016 | -0.0004 / -0.0003 | 0.0006 / 0.0006 |
| Enterprise-120 | instance | M3 | 0.0759 / 0.0799 | 0.0715 / 0.0753 | 0.0715 / 0.0753 | -0.0036 / -0.0038 | -0.0008 / -0.0008 | 0.0015 / 0.0013 |
| Stress-120 | bundle | M2_cvss | 0.1616 / 0.1671 | 0.1727 / 0.1707 | 0.1727 / 0.1707 | 0.0108 / 0.0034 | 0.0004 / 0.0001 | -0.0004 / 0.0002 |
| Stress-120 | bundle | M3 | 0.0991 / 0.1377 | 0.1073 / 0.1318 | 0.1073 / 0.1318 | 0.0079 / -0.0049 | 0.0003 / -0.0009 | 0.0012 / 0.0015 |
| Stress-120 | instance | M2_cvss | 0.1565 / 0.1524 | 0.1590 / 0.1503 | 0.1590 / 0.1503 | 0.0026 / -0.0020 | -0.0000 / -0.0001 | 0.0001 / 0.0000 |
| Stress-120 | instance | M3 | 0.0808 / 0.1125 | 0.0843 / 0.1076 | 0.0843 / 0.1076 | 0.0036 / -0.0047 | -0.0002 / -0.0001 | 0.0008 / 0.0002 |
| Stress-3Way | bundle | M2_cvss | 0.1873 / 0.2192 | 0.1860 / 0.2128 | 0.1994 / 0.2166 | 0.0006 / -0.0045 | -0.0019 / -0.0019 | 0.0053 / 0.0035 |
| Stress-3Way | bundle | M3 | 0.1166 / 0.2010 | 0.1114 / 0.1903 | 0.1232 / 0.1816 | -0.0039 / -0.0085 | -0.0013 / -0.0022 | 0.0048 / 0.0013 |
| Stress-3Way | instance | M2_cvss | 0.2022 / 0.2150 | 0.1934 / 0.2061 | 0.2006 / 0.2025 | -0.0076 / -0.0081 | -0.0012 / -0.0009 | 0.0008 / 0.0002 |
| Stress-3Way | instance | M3 | 0.1030 / 0.1726 | 0.0952 / 0.1639 | 0.1036 / 0.1539 | -0.0068 / -0.0079 | -0.0011 / -0.0009 | 0.0009 / 0.0002 |

R3 on integer stress bundles under M3 found pair reduced area on 1 of 2 endpoints, beam reduced area on 1 of 2 endpoints.

## R5. Matched expenditure

Each seed contributes 500 random portfolios at exactly the specified cost. With constant spending, partial rank correlation reduces to ordinary Spearman correlation. IQR gives the quartile endpoints. Constant outcomes are excluded. M1 alignment uses the first placement of 2024-Q1 at background probability 0.002.

| Model | Mode | Budget | Endpoint | Valid seeds | Mean | IQR |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| M2_cvss | bundle | 10% | business_loss | 20 | 0.7481 | 0.7187, 0.7834 |
| M2_cvss | bundle | 10% | critical_compromise | 20 | 0.4993 | 0.4709, 0.5403 |
| M2_cvss | bundle | 20% | business_loss | 20 | 0.7597 | 0.7379, 0.7905 |
| M2_cvss | bundle | 20% | critical_compromise | 20 | 0.4858 | 0.4433, 0.5244 |
| M2_cvss | instance | 10% | business_loss | 20 | 0.2217 | 0.1878, 0.2628 |
| M2_cvss | instance | 10% | critical_compromise | 20 | 0.1582 | 0.1083, 0.1990 |
| M2_cvss | instance | 20% | business_loss | 20 | 0.4022 | 0.3622, 0.4412 |
| M2_cvss | instance | 20% | critical_compromise | 20 | 0.2552 | 0.2120, 0.3010 |
| M2_epss | bundle | 10% | business_loss | 20 | 0.9435 | 0.9302, 0.9547 |
| M2_epss | bundle | 10% | critical_compromise | 20 | 0.6729 | 0.6319, 0.7221 |
| M2_epss | bundle | 20% | business_loss | 20 | 0.9419 | 0.9288, 0.9609 |
| M2_epss | bundle | 20% | critical_compromise | 20 | 0.6509 | 0.6158, 0.6733 |
| M2_epss | instance | 10% | business_loss | 20 | 0.8534 | 0.8315, 0.8819 |
| M2_epss | instance | 10% | critical_compromise | 20 | 0.5316 | 0.4629, 0.5887 |
| M2_epss | instance | 20% | business_loss | 20 | 0.8609 | 0.8393, 0.8765 |
| M2_epss | instance | 20% | critical_compromise | 20 | 0.5413 | 0.4979, 0.5930 |
| M3 | bundle | 10% | business_loss | 20 | 0.9686 | 0.9628, 0.9755 |
| M3 | bundle | 10% | critical_compromise | 20 | 0.6170 | 0.5651, 0.6795 |
| M3 | bundle | 20% | business_loss | 20 | 0.9700 | 0.9674, 0.9787 |
| M3 | bundle | 20% | critical_compromise | 20 | 0.5920 | 0.5447, 0.6406 |
| M3 | instance | 10% | business_loss | 20 | 0.8798 | 0.8547, 0.9084 |
| M3 | instance | 10% | critical_compromise | 20 | 0.4001 | 0.3484, 0.4562 |
| M3 | instance | 20% | business_loss | 20 | 0.8896 | 0.8852, 0.9104 |
| M3 | instance | 20% | critical_compromise | 20 | 0.4405 | 0.3872, 0.4733 |
| M1_new_0.002 | instance | 10% | business_loss | 20 | 0.2614 | 0.1562, 0.3307 |
| M1_new_0.002 | instance | 10% | critical_compromise | 20 | 0.0196 | -0.0262, 0.0721 |
| M1_new_0.002 | instance | 20% | business_loss | 20 | 0.2492 | 0.1563, 0.3419 |
| M1_new_0.002 | instance | 20% | critical_compromise | 20 | 0.0189 | -0.0359, 0.0687 |

R5 found positive mean rank association in 28 of 28 estimable cells. Rank agreement alone cannot establish portfolio optimality.

### Boutique rolling commitments

| Prior | Mode | Grid | Largest index gap | Budget | Locked actions at peak |
| :--: | :--: | :--: | :--: | :--: | :--: |
| Pure-EPSS | bundle | nested_21 | 0.0548 | 4 | currency.app |
| Pure-EPSS | bundle | nested_7 | 0.0000 | 0 | None |
| Pure-EPSS | instance | nested_21 | 0.0000 | 0 | None |
| Pure-EPSS | instance | nested_7 | 0.0000 | 0 | None |
| VulRG-EL | bundle | nested_21 | 0.2504 | 21 | email.app, ingress.os, ops_gw.os |
| VulRG-EL | bundle | nested_7 | 0.0724 | 9 | ops_gw.sshd |
| VulRG-EL | instance | nested_21 | 0.0000 | 0 | None |
| VulRG-EL | instance | nested_7 | 0.0000 | 0 | None |

Locked actions were chosen at an earlier checkpoint and are absent from the independent optimum. The trace separates local and scaled network gaps and records both M3 outcomes.

## R6. Timing and memory

Each sample starts a fresh process on the same machine with five repeats per configuration (extended to ten when IQR exceeds 10% of median). Timing uses one worker and single-threaded BLAS on an idle machine. Peak memory is the maximum process RSS. Portfolio rows use a 20% unit-cost ceiling. The total includes model construction and selection.

| Assets | Topology | Level | Build s | Rank s | Select s | Total s | Peak MiB |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| 10 | segmented_pods | IncLocal+Cert+Memo | 0.0019 | 0.0007 | N/A | N/A | 80.3 |
| 10 | segmented_pods | Portfolio | 0.0019 | N/A | 0.0203 | 0.0222 | 80.5 |
| 50 | segmented_pods | IncLocal+Cert+Memo | 0.0045 | 0.0033 | N/A | N/A | 80.6 |
| 50 | segmented_pods | Portfolio | 0.0045 | N/A | 0.0944 | 0.0989 | 80.6 |
| 100 | segmented_pods | IncLocal+Cert+Memo | 0.0089 | 0.0064 | N/A | N/A | 80.8 |
| 100 | segmented_pods | Portfolio | 0.0088 | N/A | 0.1830 | 0.1918 | 82.4 |
| 250 | segmented_pods | IncLocal+Cert+Memo | 0.0226 | 0.0175 | N/A | N/A | 81.7 |
| 250 | segmented_pods | Portfolio | 0.0232 | N/A | 0.3433 | 0.3669 | 84.0 |
| 500 | segmented_pods | IncLocal+Cert+Memo | 0.0528 | 0.0356 | N/A | N/A | 83.1 |
| 500 | segmented_pods | Portfolio | 0.0532 | N/A | 0.8033 | 0.8566 | 114.9 |
| 1000 | dense_mesh | IncLocal+Cert+Memo | 0.4905 | 0.4868 | N/A | N/A | 104.4 |
| 1000 | dense_mesh | Portfolio | 0.4671 | N/A | 50.5098 | 50.9661 | 360.3 |
| 1000 | segmented_pods | IncLocal+Cert+Memo | 0.1537 | 0.0765 | N/A | N/A | 86.0 |
| 1000 | segmented_pods | Portfolio | 0.1442 | N/A | 1.8277 | 1.9731 | 161.0 |
| 1000 | shared_chokepoint | IncLocal+Cert+Memo | 0.1269 | 0.1984 | N/A | N/A | 86.1 |
| 1000 | shared_chokepoint | Portfolio | 0.1282 | N/A | 5.3000 | 5.4287 | 168.3 |
| 2000 | dense_mesh | IncLocal+Cert+Memo | 1.0487 | 0.8872 | N/A | N/A | 144.9 |
| 2000 | dense_mesh | Portfolio | 1.0527 | N/A | 98.6984 | 99.7475 | 630.9 |
| 2000 | segmented_pods | Full-4Layer+Yen | 0.4497 | 277.9477 | N/A | N/A | 95.0 |
| 2000 | segmented_pods | IncLocal+Cert+Memo | 0.4224 | 0.1542 | N/A | N/A | 100.5 |
| 2000 | segmented_pods | IncLocal+CertOnly | 0.4209 | 0.1296 | N/A | N/A | 96.4 |
| 2000 | segmented_pods | IncLocal+MemoOnly | 0.4227 | 4.9880 | N/A | N/A | 102.4 |
| 2000 | segmented_pods | IncLocal+NoCertNoMemo | 0.4219 | 52.4649 | N/A | N/A | 96.6 |
| 2000 | segmented_pods | Portfolio | 0.4216 | N/A | 5.2451 | 5.6667 | 254.3 |
| 2000 | shared_chokepoint | IncLocal+Cert+Memo | 0.2532 | 0.4101 | N/A | N/A | 109.3 |
| 2000 | shared_chokepoint | Portfolio | 0.2541 | N/A | 11.7349 | 11.9889 | 266.6 |
| 5000 | segmented_pods | IncLocal+Cert+Memo | 2.2453 | 0.4310 | N/A | N/A | 152.5 |
| 5000 | segmented_pods | Portfolio | 2.0980 | N/A | 20.6782 | 22.7762 | 471.2 |
| 10000 | segmented_pods | IncLocal+Cert+Memo | 8.1296 | 0.7811 | N/A | N/A | 242.4 |
| 10000 | segmented_pods | Portfolio | 8.1406 | N/A | 78.0819 | 86.2115 | 893.4 |

Full recomputes every host and target with Yen per candidate. Incremental local scoring updates the affected hosts. Certification restricts work to affected top paths. Memoization reuses identical target weight vectors. The two switches are tested separately and together.

## R9. Tradeoffs and irrelevant hosts

The instance frontier includes the sequential alternatives and EPSS. A point is dominated if another has no higher residual on either endpoint and improves at least one.

| Inventory | Model | Budget | Nondominated | Default compromise / loss |
| :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | M2_cvss | 10% | lambda=1.0, VulRG-Static, Homer-Hardening-Seq | 0.4447 / 0.5140 |
| Enterprise-120 | M2_cvss | 20% | lambda=0.75, lambda=0.9, lambda=1.0, Homer-Hardening-Seq | 0.2210 / 0.2674 |
| Enterprise-120 | M2_cvss | aurc_21pt | lambda=0.75, lambda=0.9, Homer-Hardening-Seq | 0.1465 / 0.1670 |
| Enterprise-120 | M2_epss | 10% | lambda=0.0, lambda=0.1, lambda=0.25, lambda=0.5, lambda=0.75, lambda=1.0, VulRG-Static, Homer-Hardening-Seq | 0.1772 / 0.2017 |
| Enterprise-120 | M2_epss | 20% | lambda=0.25, lambda=0.5, lambda=0.75, lambda=0.9, lambda=1.0, VulRG-Static, Homer-Hardening-Seq | 0.0698 / 0.0452 |
| Enterprise-120 | M2_epss | aurc_21pt | lambda=0.1, lambda=0.25, lambda=0.5, lambda=0.75, lambda=0.9, Homer-Hardening-Seq | 0.0815 / 0.0705 |
| Enterprise-120 | M3 | 10% | lambda=0.9, lambda=1.0, VulRG-Static, Homer-Hardening-Seq | 0.1641 / 0.1721 |
| Enterprise-120 | M3 | 20% | lambda=0.75, lambda=0.9, lambda=1.0, Homer-Hardening-Seq | 0.0574 / 0.0561 |
| Enterprise-120 | M3 | aurc_21pt | lambda=0.5, lambda=0.75, lambda=0.9, Homer-Hardening-Seq | 0.0715 / 0.0753 |

### Enterprise M3 area by network weight

The sensitivity sweep averages normalized areas over individual systems.

| Weight | Static | Sequential |
| :--: | :--: | :--: |
| 0.1 | 0.0824 / 0.0790 | 0.0820 / 0.0786 |
| 0.3 | 0.0766 / 0.0788 | 0.0763 / 0.0761 |
| 0.5 | 0.0754 / 0.0842 | 0.0723 / 0.0751 |
| 0.7 | 0.0759 / 0.0958 | 0.0701 / 0.0758 |
| 0.9 | 0.0861 / 0.1265 | 0.0683 / 0.0787 |

Sequential selection lowered area in 10 of 10 matched endpoint comparisons. This comparison holds the network weight fixed within each pair.

Across the 20 joint draws, mean sequential areas were 0.0731 / 0.0755.

| Model | Sum area | Host noisy OR area |
| :--: | :--: | :--: |
| M2_cvss | 0.1465 / 0.1670 | 0.1470 / 0.1671 |
| M2_epss | 0.0815 / 0.0705 | 0.0818 / 0.0706 |
| M3 | 0.0715 / 0.0753 | 0.0718 / 0.0754 |

| Scale and centrality | Attachment | Added | Mean tau | Max shift | Jaccard 5%, 10%, 20% |
| :--: | :--: | :--: | :--: | :--: | :--: |
| global | disconnected | 0 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| connected_local | disconnected | 0 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| connected_uniform | disconnected | 0 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| global | disconnected | 60 | 1.0000 | 3.02e-13 | 1.0000, 1.0000, 1.0000 |
| connected_local | disconnected | 60 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| connected_uniform | disconnected | 60 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| global | disconnected | 120 | 1.0000 | 1.27e-12 | 1.0000, 1.0000, 1.0000 |
| connected_local | disconnected | 120 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| connected_uniform | disconnected | 120 | 1.0000 | 0 | 1.0000, 1.0000, 1.0000 |
| global | connected_local_only | 30 | 0.9991 | 0.0238 | 0.9784, 0.9944, 0.9930 |
| connected_local | connected_local_only | 30 | 0.9989 | 0.0292 | 0.9944, 0.9944, 0.9916 |
| connected_uniform | connected_local_only | 30 | 0.9988 | 0.0307 | 0.9689, 0.9889, 0.9972 |
| global | connected_local_only | 60 | 0.9981 | 0.0377 | 0.9584, 0.9807, 0.9901 |
| connected_local | connected_local_only | 60 | 0.9979 | 0.0462 | 0.9423, 0.9809, 0.9804 |
| connected_uniform | connected_local_only | 60 | 0.9977 | 0.0486 | 0.9368, 0.9833, 0.9888 |

R9 kept the original actions and budgets fixed. At 120 extra hosts, the configurations meeting the score tolerance and retaining every original selection were connected_local, connected_uniform. The default weight was nondominated in 4 of 9 model and budget combinations.

## RQ3. Matched architecture and commitment

The following M3 instance areas use 20 paired systems for each architecture. Boutique is a single-system case. The full horizon uses three dependency hops.

| Design | No dependencies | Exp-No-Dep | One hop | Two hops | Full | No-Exp | Mix 0.75 | AttackGraph-Only-Seq | EPSS-Reachability-Seq | Homer-Hardening-Seq |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Boutique | 0.6071 / 0.2490 | 0.6096 / 0.2064 | 0.6506 / 0.2030 | 0.6506 / 0.2002 | 0.6506 / 0.2002 | 0.6503 / 0.2382 | 0.6506 / 0.1959 | 0.6914 / 0.2584 | 0.5686 / 0.2453 | 0.1978 / 0.2909 |
| isolated | 0.0774 / 0.1100 | 0.0721 / 0.0764 | 0.0714 / 0.0752 | 0.0715 / 0.0753 | 0.0715 / 0.0753 | 0.0760 / 0.1043 | 0.0687 / 0.0766 | 0.0679 / 0.1053 | 0.0800 / 0.0758 | 0.0481 / 0.1398 |
| shared_transitive | 0.0774 / 0.1971 | 0.0721 / 0.1021 | 0.0733 / 0.0810 | 0.0740 / 0.0746 | 0.0741 / 0.0747 | 0.0763 / 0.0952 | 0.0696 / 0.0822 | 0.0679 / 0.1826 | 0.0800 / 0.0982 | 0.0481 / 0.2211 |
| shared_two_brokers | 0.0774 / 0.2113 | 0.0721 / 0.1066 | 0.0731 / 0.0869 | 0.0737 / 0.0809 | 0.0747 / 0.0779 | 0.0760 / 0.0967 | 0.0694 / 0.0856 | 0.0679 / 0.1957 | 0.0800 / 0.1018 | 0.0481 / 0.2352 |
| shared_redundant | 0.0774 / 0.1100 | 0.0721 / 0.0765 | 0.0762 / 0.0765 | 0.0766 / 0.0769 | 0.0766 / 0.0769 | 0.0754 / 0.0926 | 0.0697 / 0.0758 | 0.0679 / 0.1053 | 0.0800 / 0.0758 | 0.0481 / 0.1398 |
| shared_redundant_faults | 0.0774 / 0.1634 | 0.0721 / 0.0924 | 0.0762 / 0.0783 | 0.0766 / 0.0786 | 0.0766 / 0.0786 | 0.0754 / 0.0947 | 0.0697 / 0.0816 | 0.0679 / 0.1528 | 0.0800 / 0.0896 | 0.0481 / 0.1897 |
| shared_spof_dos | 0.0720 / 0.1832 | 0.0682 / 0.0930 | 0.0701 / 0.0699 | 0.0701 / 0.0699 | 0.0701 / 0.0699 | 0.0724 / 0.0969 | 0.0651 / 0.0769 | 0.0648 / 0.1718 | 0.0725 / 0.1066 | 0.0460 / 0.2109 |
| shared_transitive_dos | 0.0720 / 0.2130 | 0.0682 / 0.1007 | 0.0701 / 0.0797 | 0.0711 / 0.0714 | 0.0711 / 0.0714 | 0.0732 / 0.0962 | 0.0656 / 0.0811 | 0.0648 / 0.1985 | 0.0725 / 0.1203 | 0.0460 / 0.2408 |
| shared_two_brokers_dos | 0.0720 / 0.2284 | 0.0682 / 0.1051 | 0.0702 / 0.0856 | 0.0709 / 0.0780 | 0.0712 / 0.0748 | 0.0736 / 0.0968 | 0.0655 / 0.0845 | 0.0648 / 0.2126 | 0.0725 / 0.1265 | 0.0460 / 0.2569 |
| shared_redundant_dos | 0.0720 / 0.1115 | 0.0682 / 0.0751 | 0.0722 / 0.0747 | 0.0726 / 0.0750 | 0.0726 / 0.0750 | 0.0745 / 0.0918 | 0.0659 / 0.0748 | 0.0648 / 0.1073 | 0.0725 / 0.0774 | 0.0460 / 0.1380 |
| shared_redundant_dos_faults | 0.0720 / 0.1726 | 0.0682 / 0.0910 | 0.0722 / 0.0758 | 0.0726 / 0.0760 | 0.0726 / 0.0760 | 0.0745 / 0.0933 | 0.0659 / 0.0804 | 0.0648 / 0.1622 | 0.0725 / 0.1031 | 0.0460 / 0.2000 |
| shared_spof_leaf | 0.0698 / 0.1721 | 0.0658 / 0.0940 | 0.0675 / 0.0706 | 0.0676 / 0.0706 | 0.0676 / 0.0706 | 0.0708 / 0.0946 | 0.0633 / 0.0777 | 0.0626 / 0.1585 | 0.0707 / 0.0942 | 0.0446 / 0.2194 |
| shared_transitive_leaf | 0.0698 / 0.1993 | 0.0658 / 0.1017 | 0.0676 / 0.0810 | 0.0680 / 0.0739 | 0.0680 / 0.0740 | 0.0711 / 0.0951 | 0.0636 / 0.0817 | 0.0626 / 0.1831 | 0.0707 / 0.1028 | 0.0446 / 0.2516 |
| shared_two_brokers_leaf | 0.0698 / 0.2146 | 0.0658 / 0.1063 | 0.0678 / 0.0868 | 0.0680 / 0.0805 | 0.0686 / 0.0776 | 0.0715 / 0.0965 | 0.0636 / 0.0854 | 0.0626 / 0.1967 | 0.0707 / 0.1080 | 0.0446 / 0.2684 |
| shared_redundant_leaf | 0.0698 / 0.1100 | 0.0658 / 0.0751 | 0.0709 / 0.0753 | 0.0709 / 0.0757 | 0.0709 / 0.0757 | 0.0723 / 0.0923 | 0.0641 / 0.0747 | 0.0626 / 0.1050 | 0.0707 / 0.0755 | 0.0446 / 0.1401 |
| shared_redundant_leaf_faults | 0.0698 / 0.1647 | 0.0658 / 0.0919 | 0.0709 / 0.0774 | 0.0709 / 0.0777 | 0.0709 / 0.0777 | 0.0723 / 0.0946 | 0.0641 / 0.0809 | 0.0626 / 0.1530 | 0.0707 / 0.0928 | 0.0446 / 0.2079 |
| shared_spof | 0.0774 / 0.1705 | 0.0721 / 0.0943 | 0.0733 / 0.0706 | 0.0732 / 0.0711 | 0.0732 / 0.0711 | 0.0764 / 0.0948 | 0.0693 / 0.0780 | 0.0679 / 0.1586 | 0.0800 / 0.0912 | 0.0481 / 0.1957 |

Boutique, instance mode. Single-window actions match the independent index optimum at 35 of 35 integer budgets including zero.
Boutique, bundle mode. Single-window actions match the independent index optimum at 49 of 49 integer budgets including zero.

## RQ4. Assumed breach and planner input errors

| Inventory | Breach probability | Default area | EPSS area |
| :--: | :--: | :--: | :--: |
| ES | 0.0 | 0.0379 / 0.0799 | 0.0890 / 0.1305 |
| ES | 0.25 | 0.0701 / 0.1230 | 0.1120 / 0.1601 |
| ES | 0.5 | 0.0971 / 0.1577 | 0.1313 / 0.1833 |
| ES | 0.75 | 0.1163 / 0.1911 | 0.1443 / 0.2065 |
| Enterprise-120 | 0.0 | 0.0715 / 0.0753 | 0.1041 / 0.1184 |
| Enterprise-120 | 0.25 | 0.0780 / 0.0769 | 0.1106 / 0.1193 |
| Enterprise-120 | 0.5 | 0.0867 / 0.0790 | 0.1191 / 0.1206 |
| Enterprise-120 | 0.75 | 0.1007 / 0.0826 | 0.1327 / 0.1228 |

The crossing is the first observed loss of advantage over EPSS, interpolated between neighboring error rates. Zero means no initial advantage. N/A indicates no crossing through 30%.

| Outcome | Budget | Endpoint | Foothold flip rate |
| :--: | :--: | :--: | :--: |
| M3 | 5% | critical_compromise | 19.18% |
| M3 | 5% | business_loss | 21.66% |
| M3 | 10% | critical_compromise | N/A |
| M3 | 10% | business_loss | 29.40% |
| M3 | 20% | critical_compromise | N/A |
| M3 | 20% | business_loss | N/A |
| M3 | aurc_21pt | critical_compromise | N/A |
| M3 | aurc_21pt | business_loss | N/A |
| M2_cvss | 5% | critical_compromise | 15.67% |
| M2_cvss | 5% | business_loss | 12.85% |
| M2_cvss | 10% | critical_compromise | N/A |
| M2_cvss | 10% | business_loss | N/A |
| M2_cvss | 20% | critical_compromise | N/A |
| M2_cvss | 20% | business_loss | N/A |
| M2_cvss | aurc_21pt | critical_compromise | N/A |
| M2_cvss | aurc_21pt | business_loss | N/A |
| M2_epss | 5% | critical_compromise | N/A |
| M2_epss | 5% | business_loss | N/A |
| M2_epss | 10% | critical_compromise | N/A |
| M2_epss | 10% | business_loss | 28.72% |
| M2_epss | 20% | critical_compromise | N/A |
| M2_epss | 20% | business_loss | N/A |
| M2_epss | aurc_21pt | critical_compromise | N/A |
| M2_epss | aurc_21pt | business_loss | N/A |

## Supplement. Prior portability

| Prior | Mode | Model | Prior-only area | Sequential area |
| :--: | :--: | :--: | :--: | :--: |
| Pure-EPSS | instance | M3 | 0.1041 / 0.1184 | 0.0715 / 0.0753 |
| Two-tier | instance | M3 | 0.1057 / 0.1205 | 0.0740 / 0.0889 |
| Pure-CVSS | instance | M3 | 0.1209 / 0.1283 | 0.0703 / 0.1038 |
| VulRG-EL | instance | M3 | 0.0975 / 0.1068 | 0.0656 / 0.0709 |
| Pure-EPSS | instance | M2_cvss | 0.2363 / 0.2692 | 0.1465 / 0.1670 |
| Two-tier | instance | M2_cvss | 0.2000 / 0.2403 | 0.1278 / 0.1682 |
| Pure-CVSS | instance | M2_cvss | 0.1885 / 0.2159 | 0.0765 / 0.1570 |
| VulRG-EL | instance | M2_cvss | 0.1944 / 0.2216 | 0.1009 / 0.1295 |
| Pure-EPSS | instance | M2_epss | 0.1133 / 0.1041 | 0.0815 / 0.0705 |
| Two-tier | instance | M2_epss | 0.1268 / 0.1341 | 0.0944 / 0.1045 |
| Pure-CVSS | instance | M2_epss | 0.1573 / 0.1506 | 0.0939 / 0.1363 |
| VulRG-EL | instance | M2_epss | 0.1207 / 0.1050 | 0.0846 / 0.0842 |
| Pure-EPSS | bundle | M3 | 0.0682 / 0.0828 | 0.0547 / 0.0533 |
| Two-tier | bundle | M3 | 0.0714 / 0.0851 | 0.0567 / 0.0598 |
| Pure-CVSS | bundle | M3 | 0.0872 / 0.1076 | 0.0545 / 0.0633 |
| VulRG-EL | bundle | M3 | 0.0667 / 0.0821 | 0.0511 / 0.0487 |
| Pure-EPSS | bundle | M2_cvss | 0.1309 / 0.1813 | 0.0973 / 0.1174 |
| Two-tier | bundle | M2_cvss | 0.1161 / 0.1572 | 0.0889 / 0.1171 |
| Pure-CVSS | bundle | M2_cvss | 0.1032 / 0.1417 | 0.0622 / 0.0973 |
| VulRG-EL | bundle | M2_cvss | 0.1024 / 0.1462 | 0.0750 / 0.0906 |
| Pure-EPSS | bundle | M2_epss | 0.0826 / 0.0700 | 0.0680 / 0.0492 |
| Two-tier | bundle | M2_epss | 0.0950 / 0.0886 | 0.0764 / 0.0668 |
| Pure-CVSS | bundle | M2_epss | 0.1115 / 0.1071 | 0.0749 / 0.0769 |
| VulRG-EL | bundle | M2_epss | 0.0884 / 0.0800 | 0.0697 / 0.0552 |

## Floor sensitivity and transfer uncertainty

| Design | Model | Floor | Above (%) | Active (%) | J10 | Loss AURC |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| Enterprise-120 | M3 | fixture | 65.7800 | 20.0994 | 0.8484 | 0.0753 |
| Enterprise-120 | M3 | 0.01 | 85.7024 | 24.7585 | 0.8323 | 0.0722 |
| Enterprise-120 | M3 | 0.001 | 96.8689 | 26.6761 | 0.8278 | 0.0705 |
| Enterprise-120 | M3 | 0.0 | 100.0000 | 27.1449 | 0.8278 | 0.0699 |
| Enterprise-120 | M2_cvss | fixture | 65.7800 | 20.0994 | 0.8484 | 0.1670 |
| Enterprise-120 | M2_cvss | 0.01 | 85.7024 | 24.7585 | 0.8323 | 0.1583 |
| Enterprise-120 | M2_cvss | 0.001 | 96.8689 | 26.6761 | 0.8278 | 0.1514 |
| Enterprise-120 | M2_cvss | 0.0 | 100.0000 | 27.1449 | 0.8278 | 0.1489 |
| isolated | M1_new_0.002 | fixture | 19.1381 | 9.9357 | 0.9379 | 0.1977 |
| isolated | M1_new_0.002 | 0.01 | 35.8749 | 16.6671 | 0.8560 | 0.1830 |
| isolated | M1_new_0.002 | 0.001 | 71.4773 | 28.2140 | 0.8020 | 0.1826 |
| isolated | M1_new_0.002 | 0.0 | 100.0000 | 32.7981 | 0.7923 | 0.1459 |
| shared_transitive | M1_new_0.002 | fixture | 19.1381 | 9.9357 | 0.9347 | 0.1719 |
| shared_transitive | M1_new_0.002 | 0.01 | 35.8749 | 16.6671 | 0.8529 | 0.1649 |
| shared_transitive | M1_new_0.002 | 0.001 | 71.4773 | 28.2140 | 0.8005 | 0.1632 |
| shared_transitive | M1_new_0.002 | 0.0 | 100.0000 | 32.7981 | 0.7919 | 0.1358 |

| Design | Model | Perturbation | Budget | VulRG | AttackGraph-Only-Seq | EPSS-Reachability-Seq |
| :--: | :--: | :--: | :--: | :--: | :--: | :--: |
| shared_transitive | M3 | 0 | 5% | 0.4292 / 0.5748 | 0.4013 / 0.6842 | 0.4238 / 0.6519 |
| shared_transitive | M3 | 0 | 10% | 0.1861 / 0.1726 | 0.1556 / 0.3976 | 0.1880 / 0.4104 |
| shared_transitive | M2_cvss | 0 | 5% | 0.6929 / 0.7871 | 0.6988 / 0.8197 | 0.7110 / 0.8091 |
| shared_transitive | M2_cvss | 0 | 10% | 0.4554 / 0.4778 | 0.4295 / 0.6319 | 0.4830 / 0.6512 |
| shared_transitive | M3 | 0.25 | 5% | 0.4292 / 0.5764 | 0.4013 / 0.6846 | 0.4238 / 0.6525 |
| shared_transitive | M3 | 0.25 | 10% | 0.1861 / 0.1729 | 0.1556 / 0.3974 | 0.1880 / 0.4105 |
| shared_transitive | M2_cvss | 0.25 | 5% | 0.6929 / 0.7881 | 0.6988 / 0.8193 | 0.7110 / 0.8088 |
| shared_transitive | M2_cvss | 0.25 | 10% | 0.4554 / 0.4790 | 0.4295 / 0.6309 | 0.4830 / 0.6508 |
| shared_transitive | M3 | 0.5 | 5% | 0.4292 / 0.5770 | 0.4013 / 0.6844 | 0.4238 / 0.6524 |
| shared_transitive | M3 | 0.5 | 10% | 0.1861 / 0.1733 | 0.1556 / 0.3963 | 0.1880 / 0.4095 |
| shared_transitive | M2_cvss | 0.5 | 5% | 0.6929 / 0.7871 | 0.6988 / 0.8185 | 0.7110 / 0.8080 |
| shared_transitive | M2_cvss | 0.5 | 10% | 0.4554 / 0.4790 | 0.4295 / 0.6292 | 0.4830 / 0.6494 |
| shared_transitive | M3 | -40% | 5% | 0.4292 / 0.5376 | 0.4013 / 0.6392 | 0.4238 / 0.6048 |
| shared_transitive | M3 | -40% | 10% | 0.1861 / 0.1702 | 0.1556 / 0.3181 | 0.1880 / 0.3297 |
| shared_transitive | M2_cvss | -40% | 5% | 0.6929 / 0.7466 | 0.6988 / 0.7904 | 0.7110 / 0.7794 |
| shared_transitive | M2_cvss | -40% | 10% | 0.4554 / 0.4618 | 0.4295 / 0.5759 | 0.4830 / 0.5970 |
| shared_transitive | M3 | +40% | 5% | 0.4292 / 0.6147 | 0.4013 / 0.7212 | 0.4238 / 0.6918 |
| shared_transitive | M3 | +40% | 10% | 0.1861 / 0.1780 | 0.1556 / 0.4648 | 0.1880 / 0.4785 |
| shared_transitive | M2_cvss | +40% | 5% | 0.6929 / 0.8259 | 0.6988 / 0.8442 | 0.7110 / 0.8341 |
| shared_transitive | M2_cvss | +40% | 10% | 0.4554 / 0.4995 | 0.4295 / 0.6795 | 0.4830 / 0.6972 |
| shared_redundant_faults | M3 | 0 | 5% | 0.4409 / 0.5753 | 0.4013 / 0.6353 | 0.4238 / 0.5995 |
| shared_redundant_faults | M3 | 0 | 10% | 0.2240 / 0.2152 | 0.1556 / 0.3065 | 0.1880 / 0.3186 |
| shared_redundant_faults | M2_cvss | 0 | 5% | 0.7044 / 0.7747 | 0.6988 / 0.7922 | 0.7110 / 0.7811 |
| shared_redundant_faults | M2_cvss | 0 | 10% | 0.5107 / 0.5230 | 0.4295 / 0.5762 | 0.4830 / 0.5993 |
| shared_redundant_faults | M3 | 0.25 | 5% | 0.4409 / 0.5746 | 0.4013 / 0.6347 | 0.4238 / 0.5987 |
| shared_redundant_faults | M3 | 0.25 | 10% | 0.2240 / 0.2152 | 0.1556 / 0.3052 | 0.1880 / 0.3170 |
| shared_redundant_faults | M2_cvss | 0.25 | 5% | 0.7044 / 0.7743 | 0.6988 / 0.7919 | 0.7110 / 0.7808 |
| shared_redundant_faults | M2_cvss | 0.25 | 10% | 0.5107 / 0.5234 | 0.4295 / 0.5754 | 0.4830 / 0.5985 |
| shared_redundant_faults | M3 | 0.5 | 5% | 0.4409 / 0.5738 | 0.4013 / 0.6342 | 0.4238 / 0.5980 |
| shared_redundant_faults | M3 | 0.5 | 10% | 0.2240 / 0.2150 | 0.1556 / 0.3040 | 0.1880 / 0.3155 |
| shared_redundant_faults | M2_cvss | 0.5 | 5% | 0.7044 / 0.7735 | 0.6988 / 0.7913 | 0.7110 / 0.7802 |
| shared_redundant_faults | M2_cvss | 0.5 | 10% | 0.5107 / 0.5229 | 0.4295 / 0.5741 | 0.4830 / 0.5972 |
| shared_redundant_faults | M3 | -40% | 5% | 0.4409 / 0.5419 | 0.4013 / 0.5929 | 0.4238 / 0.5555 |
| shared_redundant_faults | M3 | -40% | 10% | 0.2240 / 0.2036 | 0.1556 / 0.2347 | 0.1880 / 0.2461 |
| shared_redundant_faults | M2_cvss | -40% | 5% | 0.7044 / 0.7489 | 0.6988 / 0.7656 | 0.7110 / 0.7543 |
| shared_redundant_faults | M2_cvss | -40% | 10% | 0.5107 / 0.5057 | 0.4295 / 0.5267 | 0.4830 / 0.5513 |
| shared_redundant_faults | M3 | +40% | 5% | 0.4409 / 0.6109 | 0.4013 / 0.6756 | 0.4238 / 0.6426 |
| shared_redundant_faults | M3 | +40% | 10% | 0.2240 / 0.2331 | 0.1556 / 0.3770 | 0.1880 / 0.3894 |
| shared_redundant_faults | M2_cvss | +40% | 5% | 0.7044 / 0.7984 | 0.6988 / 0.8176 | 0.7110 / 0.8067 |
| shared_redundant_faults | M2_cvss | +40% | 10% | 0.5107 / 0.5438 | 0.4295 / 0.6238 | 0.4830 / 0.6450 |


## Live Microservice Failover Telemetry (Online Boutique / Chaos Mesh)

Executed 124 / 124 scheduled trials on Online Boutique v0.10.8 (3 replicas, default probes, ClusterIP).

| Arm | Trials | W60 failed / total | q | Outage >=1s |
| :--: | :--: | :--: | :--: | :--: |
| B_pc_kill | 6 | 2862 / 9000 | 0.3180 | 6/6 |
| B_redis_outage | 6 | 8912 / 9000 | 0.9902 | 6/6 |
| B_cart_outage | 6 | 8977 / 9000 | 0.9974 | 6/6 |
| B_pc_outage | 6 | 6894 / 9000 | 0.7660 | 6/6 |
| C1_cart_kill1 | 20 | 0 / 30000 | 0.0000 | 0/20 |
| D_pc_killall | 10 | 4771 / 15000 | 0.3181 | 10/10 |
| D_redis_outage | 10 | 14821 / 15000 | 0.9881 | 10/10 |
| C2_pc_stallpinned | 12 | 17589 / 18000 | 0.9772 | 12/12 |
| C1_pc_kill1 | 20 | 42 / 30000 | 0.0014 | 2/20 |
| C2_pc_killpinned | 12 | 21 / 18000 | 0.0012 | 1/12 |
| X_stall_probe1s | 10 | 13837 / 15000 | 0.9225 | 10/10 |
| Y_stall_20min | 3 | 4248 / 4500 | 0.9440 | 3/3 |
