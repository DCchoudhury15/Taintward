# Names under JSON keys (test half)

Made by `bench/external/run_key_names.py`. A value counts when any sensitive
detection overlaps it. "off" is `TAINTWARD_KEY_NAMES=0` (spaCy alone, as in 0.3).

| | off | on |
|---|---:|---:|
| names found under person keys | 31.5% | 88.0% |
| other values flagged under person keys | 4.8% | 10.6% |
| values flagged under other keys | 4.3% | 4.3% |

| group | key | values | count | off | on |
|---|---|---|---:|---:|---:|
| names | `first_name` | given | 240 | 12.5% | 100.0% |
| names | `last_name` | surname | 240 | 10.8% | 100.0% |
| names | `full_name` | full | 240 | 40.8% | 99.6% |
| names | `customer_name` | full | 240 | 41.2% | 97.1% |
| names | `contact_name` | full | 240 | 42.1% | 100.0% |
| names | `cardholder_name` | full | 240 | 41.2% | 99.2% |
| names | `patient_name` | full | 240 | 37.9% | 99.6% |
| names | `employee_name` | full | 240 | 40.4% | 100.0% |
| names | `name+email` | full | 240 | 35.4% | 93.8% |
| names | `name+dob` | full | 240 | 40.8% | 99.6% |
| names | `customers[].name` | full | 240 | 42.1% | 93.3% |
| names | `name+email` | gretel_name | 240 | 29.6% | 57.9% |
| names | `name+own_email` | full | 240 | 40.8% | 95.0% |
| names | `name+own_email` | gretel_name | 240 | 38.3% | 68.3% |
| names | `name` | full | 240 | 39.6% | 39.6% |
| names | `customer` | full | 240 | 35.0% | 95.0% |
| names | `owner` | full | 240 | 44.6% | 94.2% |
| names | `assignee` | full | 240 | 41.2% | 92.9% |
| names | `contact` | full | 240 | 42.5% | 92.5% |
| names | `author` | full | 240 | 40.4% | 96.7% |
| names | `user` | full | 240 | 34.6% | 92.9% |
| names | `agent` | full | 240 | 37.1% | 91.2% |
| names | `client` | full | 240 | 40.8% | 92.5% |
| names | `nombre` | full | 240 | 41.7% | 41.7% |
| names | `nom` | surname | 240 | 10.4% | 10.4% |
| names | `prenom` | given | 240 | 8.3% | 99.2% |
| names | `vorname` | given | 240 | 11.2% | 100.0% |
| names | `nachname` | surname | 240 | 8.3% | 99.6% |
| names | `cognome` | surname | 240 | 7.5% | 100.0% |
| names | `achternaam` | surname | 240 | 7.5% | 98.8% |
| other | `name+website` | company | 240 | 5.0% | 5.0% |
| other | `name+email` | company | 240 | 7.9% | 11.7% |
| other | `name+population` | city | 240 | 7.9% | 7.9% |
| other | `name+price` | product | 90 | 0.0% | 0.0% |
| other | `name+email` | famous | 90 | 7.8% | 35.6% |
| other | `name` | famous | 90 | 10.0% | 10.0% |
| other | `customer` | famous | 90 | 6.7% | 33.3% |
| other | `name+own_email` | company | 240 | 3.3% | 9.6% |
| other | `name+own_email` | famous | 90 | 6.7% | 56.7% |
| other | `name` | product | 90 | 0.0% | 0.0% |
| other | `name` | company | 240 | 5.8% | 5.8% |
| other | `name` | city | 240 | 5.0% | 5.0% |
| other | `customer` | company | 240 | 6.7% | 10.4% |
| other | `client` | company | 240 | 4.6% | 9.2% |
| other | `owner` | product | 90 | 0.0% | 2.2% |
| other | `assignee` | product | 90 | 0.0% | 2.2% |
| other | `user` | product | 90 | 0.0% | 2.2% |
| other | `author` | company | 240 | 5.0% | 7.9% |
| other | `full_name` | company | 240 | 5.4% | 25.8% |
| other | `customer_name` | company | 240 | 5.0% | 7.1% |
| other | `contact` | company | 240 | 2.5% | 7.1% |
| other | `agent` | product | 90 | 0.0% | 1.1% |
| control | `product` | product | 90 | 0.0% | 0.0% |
| control | `company` | company | 240 | 5.0% | 5.0% |
| control | `city` | city | 240 | 8.3% | 8.3% |
| control | `plan` | product | 90 | 0.0% | 0.0% |
| control | `title` | product | 90 | 0.0% | 0.0% |

Run time 9 s.
