#!/usr/bin/env python3
"""Print, as JSON, every distribution installed for the Python running this:
its name, its version and the URLs its metadata names.

Run inside the image under test, where the dependency set is the one that
ships. The image holds no copy of this file, so security-scan feeds it on
stdin:

    docker run --rm -i --network none --entrypoint /opt/venv/bin/python \\
      certmate:scan - < scripts/describe_installed_distributions.py

scripts/repository_advisories.py reads the URLs for the GitHub repository each
package names, and asks it for the advisories it publishes. Standard library
only: the image's Python runs it.
"""
import importlib.metadata
import json


def describe():
    found = []
    for distribution in importlib.metadata.distributions():
        metadata = distribution.metadata
        urls = [metadata.get("Home-page"), metadata.get("Download-URL")]
        urls += [entry.split(",", 1)[-1].strip() for entry in metadata.get_all("Project-URL") or []]
        found.append({"name": metadata.get("Name"), "version": distribution.version,
                      "urls": [url for url in urls if url]})
    return sorted(found, key=lambda entry: str(entry["name"]).lower())


if __name__ == "__main__":
    print(json.dumps(describe(), indent=1))
