# Bundled wordlist choices

Kartoos chooses a purpose-built list for each discovery tool and uses the whole
list. Scan profiles control request rate, target count, and run time; they do not
truncate a wordlist to its first N entries.

| Use | Image path | Selected list |
|---|---|---|
| DNS subdomain brute force and HTTP `Host` fuzzing | `subdomain discovery.txt` | Bundled 110,000-name domain candidate list |
| Web path discovery | `web directory discovery.txt` | Bundled web content discovery list |
| Hidden query parameter discovery | `hidden parameters.txt` | Bundled high-coverage parameter name list |
| API route discovery | `/opt/kiterunner/routes-small.kite` | Assetnote's precompiled Kiterunner `routes-small.kite` |
| DNS resolution | `resolvers.txt`, `resolvers-trusted.txt` | Resolver endpoints, not fuzzing dictionaries |

The DNS, path, parameter, and resolver lists are bundled in this directory and
copied into the image. Docker builds do not fetch these lists over the network.
Kiterunner's precompiled list remains fetched from Assetnote's CDN in the
existing tool-data build step.

The DNS and HTTP virtual-host stages intentionally share the same subdomain
candidate list because both need host labels. Directory fuzzing writes its
structured FFUF output to the content-discovery `logs/` folder and a readable
consolidated path list to `all_paths.txt`.
