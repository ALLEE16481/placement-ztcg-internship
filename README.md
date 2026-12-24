# placement-ztcg-internship

Security lab repository: secret-scanning hardening, vulnerability disclosure
policy, and a deterministic synthetic SIEM log generator.

## Quick start

~~~bash
git clone https://github.com/ALLEE16481/placement-ztcg-internship.git
cd placement-ztcg-internship

# 1. Verify no secrets are present
gitleaks detect --source . --verbose --redact

# 2. Generate synthetic logs
python3 generate_logs.py --count 200 --out logs/synthetic.jsonl

# 3. Inspect a few events
head -3 logs/synthetic.jsonl
jq -r 'select(.event_type=="auth_failure") | .src_ip' logs/synthetic.jsonl \
  | sort | uniq -c | sort -rn
~~~

## Structure
- `.gitignore` — blocks `.env`, PEM, and key files
- `.gitleaks.toml` — secret patterns
- `SECURITY.md` — vulnerability disclosure policy
- `generate_logs.py` — synthetic SIEM log generator (seeded, deterministic)
- `logs/synthetic.jsonl` — sample output (fake data, gitignored)

## Verification
- `gitleaks detect` reports "no leaks found"
- `.env`, `*.pem`, `*.key` are ignored by git
- `python3 generate_logs.py` produces identical output on repeated runs
