# Informe de priorización de vulnerabilidades



**Hallazgos:** 5 · **KEV:** 3 · **Activos:** 2



## Resumen ejecutivo



El ranking combinado considera severidad técnica, evidencia de explotación, probabilidad EPSS y contexto del activo. CVSS por sí solo no refleja explotación observada ni importancia empresarial.



## Detalle de remediación



| # | Host / activo | CVE | CVSS | KEV | EPSS | Prioridad | Motivo |

|---:|---|---|---:|:---:|---:|---:|---|

| 1 | 192.168.56.10 / Servidor web de laboratorio | CVE-2021-44228 | 10.0 | Sí | 97.0% | 99.25 | CISA KEV: explotación observada; EPSS 97.0%; CVSS 10.0; activo expuesto a internet; activo de importancia alta/crítica |

| 2 | 192.168.56.10 / Servidor web de laboratorio | CVE-2017-0144 | 8.1 | Sí | 72.0% | 84.45 | CISA KEV: explotación observada; EPSS 72.0%; CVSS 8.1; activo expuesto a internet; activo de importancia alta/crítica |

| 3 | 192.168.56.20 / PC de pruebas | CVE-2023-4863 | 8.8 | Sí | 35.0% | 68.35 | CISA KEV: explotación observada; EPSS 35.0%; CVSS 8.8 |

| 4 | 192.168.56.10 / Servidor web de laboratorio | CVE-2023-38408 | 9.8 | No | 19.0% | 58.85 | EPSS 19.0%; CVSS 9.8; activo expuesto a internet; activo de importancia alta/crítica |

| 5 | 192.168.56.20 / PC de pruebas | CVE-2022-30190 | 7.8 | No | 12.0% | 38.10 | EPSS 12.0%; CVSS 7.8 |



## Comparación con orden CVSS



| Posición CVSS | CVE | CVSS | Posición combinada | Score |

|---:|---|---:|---:|---:|

| 1 | CVE-2021-44228 | 10.0 | 1 | 99.25 |

| 2 | CVE-2023-38408 | 9.8 | 4 | 58.85 |

| 3 | CVE-2023-4863 | 8.8 | 3 | 68.35 |

| 4 | CVE-2017-0144 | 8.1 | 2 | 84.45 |

| 5 | CVE-2022-30190 | 7.8 | 5 | 38.10 |



## Fórmula



`45 × CVSS/10 + 25 × EPSS + 20 si KEV + hasta 10 por contexto`



El contexto aporta 6 puntos si el activo está expuesto a internet y hasta 4 por criticidad. Pesos heurísticos y configurables; validar con la política de cada organización. La ausencia de datos EPSS/KEV no demuestra que una vulnerabilidad sea segura.



## Alcance



El informe no valida versiones ni explotabilidad. Revisar falsos positivos, controles compensatorios y ventanas de mantenimiento antes de remediar.

