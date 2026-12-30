# PriorizaVuln

Herramienta Python para ordenar hallazgos Nessus Essentials (`.nessus`) y OpenVAS/GVM (XML) usando CVSS, CISA KEV, EPSS y contexto del activo. No requiere dependencias externas.

## Uso

```powershell
python src/prioriza.py examples/nessus-ejemplo.nessus --assets examples/activos.csv --kev data/kev-ejemplo.json --epss data/epss-ejemplo.csv --out informe-priorizado
```

Genera un resumen ejecutivo y detalle en `informe.md`, además de `prioritized.csv`. Si no se indican feeds locales, intenta consultar CISA KEV y la API EPSS de FIRST. `--offline` impide las consultas de red. El CSV EPSS lleva columnas `cve,epss`; KEV usa el JSON publicado por CISA. Para un informe OpenVAS usa `--format openvas`.

## Criterio

`45 × CVSS/10 + 25 × EPSS + 20 puntos si KEV + hasta 10 por contexto`. El contexto aporta hasta 6 puntos por exposición a internet y 4 por criticidad alta/crítica (2 para media). Es una heurística transparente que debe calibrarse con la política de la organización.

## Datos de demostración y laboratorio

El informe Nessus incluido es sintético; las muestras de KEV y EPSS son didácticas y no están actualizadas. Para probarlo con Metasploitable, usa una red virtual aislada, sin adaptador puente ni reenvío de puertos a internet. Escanea solo sistemas propios o autorizados. El programa prioriza los resultados: no explota sistemas ni valida versiones instaladas.

Fuentes: [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), [FIRST EPSS API](https://api.first.org/data/v1/epss) y [documentación EPSS](https://www.first.org/epss/).
