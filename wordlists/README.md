# Bundled wordlist choices

Kartoos chooses a purpose-built list for each discovery tool and uses the whole
list. Scan profiles control request rate, target count, and run time; they do not
truncate a wordlist to its first N entries.

| Use | Image path | Selected list |
|---|---|---|
| DNS subdomain brute force and HTTP `Host` fuzzing | `subdomain discovery.txt` | SecLists `Discovery/DNS/subdomains-top1million-110000.txt` |
| Web path discovery | `web directory discovery.txt` | SecLists `Discovery/Web-Content/raft-medium-directories.txt` |
| Hidden query parameter discovery | `hidden parameters.txt` | SecLists `Discovery/Web-Content/burp-parameter-names.txt` |
| API route discovery | `/opt/kiterunner/routes-small.kite` | Assetnote's precompiled Kiterunner `routes-small.kite` |
| DNS resolution | `resolvers.txt`, `resolvers-trusted.txt` | Resolver endpoints, not fuzzing dictionaries |

The three SecLists files are fetched at Docker image build time from pinned
commit `61060549893d61b428d2184bb719abf23b4b3f13`; comments, blank lines, and
duplicate entries are removed. Kiterunner's list is fetched from Assetnote's
Kiterunner wordlist CDN in the existing Docker build step.

The DNS and HTTP virtual-host stages intentionally share the same subdomain
candidate list because both need host labels. Directory fuzzing writes its
structured FFUF output to the content-discovery `logs/` folder and a readable
consolidated path list to `all_paths.txt`.
