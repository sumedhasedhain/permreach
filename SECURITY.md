# Security

Report a vulnerability privately with **Security > Report a vulnerability** on the GitHub repository. Please do not open a public issue for it. Only the newest release gets fixes.

These count as vulnerabilities:

- a secret from a configuration file appears in an error message, or in a report although it has a form that `tests/test_masking.py` lists
- permreach changes, creates or runs something other than the file named by `-o`, or uses the network
- a configuration file makes the HTML report run code or load something
- a configuration file makes permreach hang

Masking is a heuristic. A credential form that it does not know, or a risky rule that permreach misses, is a normal bug: please open an issue with a synthetic example. Never attach your real configuration.
