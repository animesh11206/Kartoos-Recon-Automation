# Bundled wordlist choices

Kartoos bundles full source lists and uses ordered prefixes for quick, standard,
and low-bandwidth scans. Deep mode uses the full DNS list.
Host-based tools still receive all discovered hosts; dictionary size and
aggregate request rates control the work spent on each host.

| Use | Image path | Selected list |
|---|---|---|
| DNS subdomain brute force | `subdomain discovery.txt` | 5,000 quick / 25,000 standard / 110,000 deep names |
| HTTP `Host` fuzzing | `subdomain discovery.txt` | 500 quick / 2,500 standard / 5,000 deep names |
| Web path discovery | `web directory discovery.txt` | 500 quick / 1,500 standard / 2,571 deep paths |
| Hidden query parameter discovery | `hidden parameters.txt` | 750 quick / 2,000 standard / 4,000 deep parameters |
| API route discovery | `/opt/kiterunner/routes-small.kite` | Assetnote's precompiled Kiterunner `routes-small.kite` |
| DNS resolution | `resolvers.txt`, `resolvers-trusted.txt` | Resolver endpoints, not fuzzing dictionaries |

The DNS, path, parameter, and resolver lists are bundled in this directory and
copied into the image. Docker builds do not fetch these lists over the network.
Kiterunner's precompiled list remains fetched from Assetnote's CDN in the
existing tool-data build step.

The DNS and HTTP virtual-host stages intentionally share the same subdomain
candidate list because both need host labels. Shorter prefixes preserve common
names while allowing the tools to cover every discovered host. Directory
fuzzing writes structured FFUF output to the content-discovery `logs/` folder
and a readable consolidated path list to `all_paths.txt`.
