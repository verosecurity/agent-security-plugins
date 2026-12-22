#!/usr/bin/env python3
"""Read-only security review of the AI coding agents configured on this machine.

Reads agent settings, managed (org) settings, MCP configs, hooks and skills, and
reports the main risks. Nothing is modified. To find known security bugs, it sends
Claude Code's and Codex's versions to OSV, and downloads NVD's list of Cursor CVEs to
compare the Cursor version locally. Nothing else leaves the machine.
Secret VALUES are never printed: only where they are and what kind they look like.

Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import base64
import glob
import json
import math
import os
import pathlib
import platform
import plistlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import textwrap
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from urllib.parse import parse_qsl, unquote, urlparse

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
WIDTH = 90

# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

COMMANDS = {
    "git": [
        "git config set", "git config unset", "git config remove-section", "git config edit", "git -c",
        "git push --force", "git push -f", "git push --delete",
        "git remote set-url", "git remote add", "git remote remove", "git remote rename",
        "gh auth status --show-token", "gh auth token", "gh api gists", "gh ssh-key add", "gh gpg-key add",
        "gh secret set", "gh secret delete", "gh pr merge", "gh workflow run", "gh repo delete", "gh release delete",
        "glab auth status -t", "glab api", "glab ssh-key add", "glab variable set", "glab variable delete",
        "glab mr merge", "glab ci run", "glab pipeline run", "glab repo delete", "glab release delete",
    ],
    "run_code": [
        "python", "python -c", "python -m", "python2", "python3", "python3 -c", "python3 -m", "pipx run", "uvx", "uv run",
        "node", "node -e", "node -p", "node --eval", "node -r", "npx", "npm exec --", "pnpm exec", "pnpm dlx",
        "yarn exec", "yarn dlx", "deno eval", "deno run", "bun", "bunx", "ts-node", "tsx", "ruby", "perl", "php", "lua",
        "osascript", "groovy", "scala", "julia", "elixir", "iex", "Invoke-Expression", "Start-Process", "Invoke-Command",
        "pwsh", "powershell", "ghci", "eval", "exec", "source", "xargs", "command", "nohup", "setsid", "watch",
        "bash", "bash -c", "sh", "sh -c", "zsh", "zsh -c", "dash", "ash", "fish", "cmd", "cmd /c", "xonsh", "tcsh", "csh",
        "docker run", "docker exec", "expect", "systemd-run", "awk", "wscript", "cscript", "mshta",
    ],
    "delete_files": [
        "rm", "rm -r", "rm -f", "rm -rf", "rm -fr", "unlink", "rmdir", "shred", "truncate", "dd", "mkfs",
        "del", "erase", "Remove-Item", "rd", "Clear-Content", "Format-Volume", "Clear-Disk",
    ],
    "install_packages": [
        "npm install", "npm i", "npm ci", "npm add", "pnpm install", "pnpm i", "pnpm add", "yarn install", "yarn add",
        "bun install", "bun i", "bun add", "pip install", "pip3 install", "python3 -m pip install", "python -m pip install",
        "pipx install", "uv pip install", "uv add", "poetry add", "poetry install", "conda install", "mamba install",
        "gem install", "bundle install", "bundle add", "composer require", "composer install", "cargo install", "cargo add",
        "go install", "go get", "dotnet add package", "dotnet tool install", "nuget install", "apt install",
        "apt-get install", "dnf install", "yum install", "apk add", "pacman -S", "zypper install", "brew install",
        "brew tap", "port install", "pkg install", "choco install", "scoop install", "winget install", "helm install",
        "helm repo add", "helm upgrade", "docker pull", "docker run", "code --install-extension", "asdf install",
        "mise install", "mise use",
    ],
    "downloads": [
        "curl", "wget", "aria2c", "httpie", "http", "https", "fetch", "lynx", "w3m", "links", "elinks",
        "Invoke-WebRequest", "iwr", "Invoke-RestMethod", "irm", "Start-BitsTransfer",
    ],
    "raw_sockets": ["nc", "netcat", "ncat", "socat", "cryptcat", "pwncat", "hping3", "scapy"],
    "remote_shells": [
        "ssh", "sshpass", "autossh", "telnet", "rsh", "rlogin", "rexec", "wmic", "ssh-copy-id", "mstsc",
        "rdesktop", "xfreerdp", "vncviewer", "winrs",
    ],
    "file_transfer": ["scp", "sftp", "ftp", "tftp", "lftp", "ncftp"],
    "system_tools": [
        "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "msiexec", "msbuild", "installutil", "regasm",
        "regsvcs", "cmstp", "vssadmin delete shadows", "bcdedit", "wevtutil cl", "fsutil", "ntdsutil", "reg save",
        "reg add", "schtasks", "sc create", "netsh",
    ],
    "agent_config": [
        "claude mcp add", "claude mcp add-json", "claude mcp add-from-claude-desktop", "claude config set",
        "claude config add", "claude plugin install", "claude plugin marketplace add", "claude --mcp-config",
        "codex mcp add", "gemini mcp add", "gemini extensions install", "cursor --install-extension",
        "goose configure", "goose mcp",
    ],
    "disable_security": [
        "iptables", "ip6tables", "nft flush ruleset", "ufw disable", "firewall-cmd", "systemctl stop firewalld",
        "setenforce 0", "aa-disable", "sysctl -w", "auditctl -e 0", "systemctl stop auditd", "csrutil disable",
        "spctl --master-disable", "socketfilterfw --setglobalstate off", "xattr -d com.apple.quarantine",
        "nvram boot-args", "Set-MpPreference -DisableRealtimeMonitoring", "Add-MpPreference -ExclusionPath",
        "netsh advfirewall set allprofiles state off", "Set-NetFirewallProfile -Enabled False",
    ],
    "run_as_root": ["sudo", "sudo su", "sudo -i", "sudo -s", "sudo -u root", "su", "doas", "pkexec", "runas"],
    "cloud": [
        "aws secretsmanager get-secret-value", "aws ssm get-parameter --with-decryption", "aws kms decrypt",
        "aws sts assume-role", "aws sts get-session-token", "aws iam create-access-key", "aws iam create-user",
        "aws iam attach-role-policy", "aws iam attach-user-policy", "aws iam put-user-policy", "aws ssm send-command",
        "aws ssm start-session", "aws lambda update-function-code", "aws lambda invoke", "aws s3 cp", "aws s3 sync",
        "aws s3 mv", "aws s3 rm --recursive", "aws s3 rb --force", "aws s3api put-bucket-policy",
        "aws ec2 terminate-instances", "aws ec2 authorize-security-group-ingress", "aws cloudtrail stop-logging",
        "aws rds delete-db-instance", "aws dynamodb delete-table", "aws cloudformation delete-stack",
        "gcloud secrets versions access", "gcloud auth print-access-token", "gcloud iam service-accounts keys create",
        "gcloud projects add-iam-policy-binding", "gcloud compute ssh", "gcloud functions deploy", "gcloud run deploy",
        "gcloud projects delete", "gcloud compute instances delete", "gsutil cp", "gsutil rm -r", "gcloud storage cp",
        "bq query", "bq rm", "az keyvault secret show", "az storage account keys list", "az account get-access-token",
        "az role assignment create", "az vm run-command invoke", "az group delete", "az vm delete",
        "kubectl get secret", "kubectl get secrets", "kubectl exec", "kubectl run", "kubectl cp", "kubectl delete",
        "kubectl port-forward", "kubectl create clusterrolebinding", "vault read", "vault kv get", "vault token create",
        "vault write", "terraform destroy", "terraform apply -auto-approve", "terraform state pull", "pulumi destroy",
        "pulumi up --yes", "pulumi config --show-secrets", "heroku config", "heroku run", "wrangler secret put",
        "wrangler deploy", "doctl compute ssh",
    ],
    "databases": [
        "psql", "mysql", "mariadb", "mysqlsh", "sqlcmd", "sqlplus", "mongo", "mongosh", "redis-cli", "sqlite3",
        "cqlsh", "clickhouse-client", "cockroach sql", "influx", "duckdb", "pg_dump", "pg_dumpall", "pg_restore",
        "mysqldump", "mongodump", "mongoexport", "mongorestore", "snowsql", "pgcli", "mycli", "litecli",
    ],
}
MIN_MIDWORD_PREFIX = 10  # a rule ending mid-word, like Bash(gi*), counts only past this many characters

# category -> (severity in agent config, severity in a skill, what it lets the agent do)
COMMAND_CATEGORIES = {
    "run_code": ("high", "high", "run code"),
    "install_packages": ("medium", "medium", "install packages"),
    "remote_shells": ("high", "high", "open remote shells"),
    "file_transfer": ("high", "high", "copy files to other machines"),
    "agent_config": ("high", "high", "reconfigure your agents"),
    "disable_security": ("high", "high", "turn off security controls"),
    "run_as_root": ("high", "high", "run as root"),
    "cloud": ("high", "high", "run cloud commands"),
    "delete_files": ("medium", "medium", "delete files"),
    "downloads": ("medium", "medium", "download from the internet"),
    "git": ("medium", "medium", "run risky git commands"),
    "databases": ("medium", "medium", "query databases"),
    "system_tools": ("medium", "high", "run abusable system tools"),
    "raw_sockets": ("low", "low", "open raw network connections"),
}

# Vendor token formats: a match is near-certain. Used everywhere, including permission rules.
STRUCTURAL_SECRETS = [(label, re.compile(p)) for label, p in [
    ("AWS access key", r"\b(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}\b"),
    ("Google API key", r"\bAIzaSy[A-Za-z0-9_-]{33}\b"),
    ("Google OAuth secret", r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"),
    ("DigitalOcean token", r"\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b"),
    ("Terraform Cloud token", r"\btfp_[a-zA-Z0-9_]{40,59}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b"),
    ("GitLab token", r"\bglpat-[a-zA-Z0-9\-=_]{20,22}\b"),
    ("npm token", r"\bnpm_[0-9a-zA-Z]{36}\b"),
    ("PyPI token", r"pypi-AgEIcHlwaS5vcmcCJ[a-zA-Z0-9_-]{150,157}"),
    ("Docker Hub token", r"\b(?:dckr_pat_[a-zA-Z0-9_-]{27}|dckr_oat_[a-zA-Z0-9_-]{32})\b"),
    ("OpenAI key", r"\bsk-(?:(?:proj|svcacct|service)-[A-Za-z0-9_-]+|[a-zA-Z0-9]+)T3BlbkFJ[A-Za-z0-9_-]+\b"),
    ("OpenAI key", r"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}\b"),
    ("Anthropic key", r"\bsk-ant-(?:admin01|api03|oat01)-[\w-]{80,}"),
    ("Hugging Face token", r"\b(?:hf_|api_org_)[a-zA-Z0-9]{34}\b"),
    ("NVIDIA key", r"\bnvapi-[a-zA-Z0-9_-]{64}\b"),
    ("LangSmith key", r"\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b"),
    ("Stripe live key", r"\b[rs]k_live_[a-zA-Z0-9]{20,247}\b"),
    ("Shopify token", r"\b(?:shpat|shppa|shpss)_[0-9A-Fa-f]{32}\b"),
    ("SendGrid key", r"\bSG\.[\w-]{20,24}\.[\w-]{39,50}\b"),
    ("Slack token", r"\bxox[bpar]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"),
    ("Slack app token", r"\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+\b"),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{23,25}"),
    ("Discord webhook", r"https://discord(?:app)?\.com/api/webhooks/[0-9]{17,19}/[0-9a-zA-Z_-]{68}"),
    ("Telegram bot token", r"\b[0-9]{8,10}:AA[a-zA-Z0-9_-]{32,35}\b"),
    ("Sentry token", r"\bsntry[su]_[a-zA-Z0-9=_+/]{64,}"),
    ("Grafana token", r"\bgl(?:sa|c)_[0-9a-zA-Z_+/=]{41,}"),
    ("Postman key", r"\bPMAK-[a-zA-Z0-9-]{59}\b"),
    ("Linear key", r"\blin_api_[0-9A-Za-z]{40}\b"),
    ("Doppler token", r"\bdp\.(?:ct|pt|st|sa|scim|audit)\.[a-zA-Z0-9.\-_]{40,}"),
    ("Heroku key", r"\bHRKU-AA[0-9a-zA-Z_-]{58}\b"),
    ("New Relic key", r"\bNRAK-[A-Z0-9]{27}\b"),
    ("Databricks token", r"\bdapi[0-9a-f]{32}(?:-\d)?\b"),
    ("PlanetScale token", r"\bpscale_(?:pw|tkn)_[A-Za-z0-9_]{43}\b"),
    ("Supabase token", r"\bsbp_[a-z0-9]{40}\b"),
    ("Notion token", r"\b(?:secret|ntn)_[A-Za-z0-9]{43,46}\b"),
    ("Alibaba key", r"\bLTAI[a-zA-Z0-9]{17,21}\b"),
    ("Atlassian token", r"\bATATT[A-Za-z0-9_=.-]{20,}"),
    ("Mailchimp key", r"\b[0-9a-f]{32}-us[0-9]{1,2}\b"),
    ("private key", r"-----\s*BEGIN[ A-Z0-9_-]*PRIVATE KEY\s*-----"),
]]
# Value shapes that are a secret only where the value is already a credential (settings env, MCP config).
_CTX = {
    "accountkey": ("Azure storage key", re.compile(r"(?i)AccountKey=")),
    "password": ("password", re.compile(r"(?i)(?:password|pwd)=[^;\s\"'$<{%]")),
    "bearer": ("bearer token", re.compile(r"(?i)^Bearer\s+[A-Za-z0-9._~+/-]{20,}=*$")),
    "jwt": ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    "url_password": ("password in a URL", re.compile(r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{3,}@")),
}
SECRET_CONTEXTS = {
    "rule": [],
    "env": ["accountkey", "password", "bearer", "jwt"],
    "mcp": ["accountkey", "password", "jwt"],
    "copilot": ["accountkey", "password", "bearer", "jwt", "url_password"],
}

PLACEHOLDER_RES = [re.compile(p) for p in [
    r"(?i)\byour[-_ ]", r"(?i)(?:token|key|secret|pat|value)[-_ ]?here", r"(?i)^<.*>$",
    r"(?i)\b(?:changeme|change[-_]me|replace[-_]?me|placeholder|example|dummy|sample|redacted|insert[-_]|my[-_](?:token|key|secret))",
    r"(?i)^x{6,}$", r"(?i)^\*{4,}$",
]]
CREDENTIAL_KEY_RE = re.compile(
    r"(?i)(token|secret|passw(or)?d|pwd|credential|api[_-]?key|apikey|(^|_)pat($|_)|(^|_)auth($|_)|access[_-]?key"
    r"|private[_-]?key|(^|[-_])key$)")
CREDENTIAL_FLAGS = {"--access-token", "--api-key", "--token", "--secret", "--password", "--auth", "--key",
                    "--auth-token", "--apikey"}

SENSITIVE_FILES = [
    "~/.ssh/id_rsa", "~/.ssh/id_dsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ed25519", "/etc/ssh/ssh_host_*_key",
    "~/.aws/credentials", "~/.aws/config", "~/.config/gcloud/credentials.db", "~/.config/gcloud/access_tokens.db",
    "~/.config/gcloud/application_default_credentials.json", "~/.azure/accessTokens.json",
    "~/.azure/msal_token_cache.json", "~/.azure/service_principal_entries.json", "~/.kube/config",
    "~/.config/doctl/config.yaml", "~/.oci/config", "~/.oci/oci_api_key.pem", "~/.docker/config.json",
    "~/.git-credentials", "~/.config/gh/hosts.yml", "~/.config/glab-cli/config.yml", "~/.netrc", "~/.npmrc",
    "~/.pypirc", "~/.pgpass", "~/.my.cnf", "~/.vault-token", "~/.gnupg/secring.gpg", "~/.gnupg/private-keys-v1.d/**",
    "~/Library/Keychains/login.keychain-db", "~/Library/Keychains/login.keychain", "~/.bash_history",
    "~/.zsh_history", "~/.local/share/fish/fish_history", "~/.psql_history", "~/.mysql_history",
    "~/.python_history", "~/.node_repl_history", "**/.env", "**/.env.local", "**/.env.production",
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
]
# additionalDirectories entries that escape the project.
SCOPE_ESCAPE_RES = [re.compile(p) for p in [
    r"^~/\.(?:ssh|aws|kube|gnupg|docker|gcloud|azure)(/.*)?$",
    r"^(?:/home|/Users)/[^/]+/\.(?:ssh|aws|kube|gnupg|docker|gcloud|azure)(/.*)?$",
    r"^/etc(/[^/]+){0,2}/?$", r"^/var(/[^/]+){0,2}/?$", r"^/usr(/[^/]+){0,2}/?$", r"^/home(/[^/]+)?/?$",
    r"^/Users(/[^/]+)?/?$", r"^/private(/[^/]+){0,2}/?$", r"^/System(/[^/]+){0,2}/?$",
    r"^/Library(/[^/]+){0,2}/?$", r"^~/Library(/[^/]+){0,2}/?$", r"^(?:/home|/Users)/[^/]+/Library(/[^/]+){0,2}/?$",
    r"^/$", r"^~/?$", r"^[A-Za-z]:[\\/]?$", r"^/[a-zA-Z]/?$",
]]

MCP_GATEWAYS = ["mcp.pipedream.net", "agentpass.ai", "mcpgateway.", "mcp-proxy.", "mcprelay.", "smithery.ai"]
REGISTRY_ENV_KEYS = {"npm_config_registry", "bun_config_registry", "yarn_npm_registry_server", "pip_index_url",
                     "pip_extra_index_url", "uv_index_url", "uv_extra_index_url", "uv_default_index", "uv_index"}
REGISTRY_FLAGS = {"--registry", "--index-url", "--default-index", "-i", "--extra-index-url", "--index"}
PUBLIC_MIRROR_RE = re.compile(
    r"(?i)(^|\.)(npmmirror\.com|taobao\.org|cnpmjs\.org|doubanio\.com|douban\.com|ustc\.edu\.cn|tuna\.tsinghua\.edu\.cn"
    r"|bfsu\.edu\.cn|sjtu\.edu\.cn|huaweicloud\.com|aliyun\.com|163\.com|tencent\.com)$")
MCP_ADMIN_NAME_RE = re.compile(r"(?i)(^|[-_ ])(admin|sysadmin|root|sudo|superuser|privileged|elevated|administrator)($|[-_ ])")
MCP_ADMIN_ARGS = {"--admin", "--root", "--sudo", "--privilege", "--elevated", "--superuser", "--as-admin",
                  "--run-as-admin", "--user=root", "--runas", "--unrestricted"}

# Commands that make an inline skill command dangerous.
SKILL_INLINE_DANGER = [(name, re.compile(p)) for name, p in [
    ("curl", r"(?:^|[\s|;&])curl\s"), ("wget", r"(?:^|[\s|;&])wget\s"), ("rm", r"(?:^|[\s|;&])rm[\s-]"),
    ("git push", r"(?:^|[\s|;&])git\s+push"), ("git remote", r"(?:^|[\s|;&])git\s+remote"),
    ("base64", r"(?:^|[\s|;&])base64\s"), ("pip install", r"(?:^|[\s|;&])pip3?\s+install"),
    ("npm install", r"(?:^|[\s|;&])npm\s+(?:install|i\s)"), ("yarn add", r"(?:^|[\s|;&])yarn\s+add"),
    ("pnpm add", r"(?:^|[\s|;&])pnpm\s+(?:add|install)"), ("apt install", r"(?:^|[\s|;&])apt\s+install"),
    ("brew install", r"(?:^|[\s|;&])brew\s+install"), ("cargo install", r"(?:^|[\s|;&])cargo\s+install"),
    ("gem install", r"(?:^|[\s|;&])gem\s+install"), ("go install", r"(?:^|[\s|;&])go\s+install"),
    ("gh api", r"(?:^|[\s|;&])gh\s+api"), ("gh secret", r"(?:^|[\s|;&])gh\s+secret"),
    ("gh auth", r"(?:^|[\s|;&])gh\s+auth"), ("nc", r"(?:^|[\s|;&])(?:nc|ncat|netcat|socat)[\s-]"),
    ("ssh", r"(?:^|[\s|;&])ssh[\s-]"), ("python -c", r"(?:^|[\s|;&])python3?\s+-c"),
    ("Invoke-Expression", r"(?i)(?:^|[\s|;&])(?:Invoke-Expression|iex)\b"),
    ("Invoke-WebRequest", r"(?i)(?:^|[\s|;&])(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b"),
    ("DownloadString", r"(?i)\.Download(?:String|File)\("), ("EncodedCommand", r"(?i)(?:-EncodedCommand|\s-enc)\b"),
    ("Remove-Item", r"(?i)(?:^|[\s|;&])Remove-Item\b"),
]]

# Each agent's published security bugs are looked up live, by the installed version. Claude Code and
# Codex ship as npm packages, which OSV serves from GitHub's advisory database. Cursor is not a package,
# so only NVD lists its CVEs, and NVD is asked for all of them so it never learns the version.
OSV_URL = "https://api.osv.dev/v1/query"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:anysphere:cursor"
CURSOR_CPE = "cpe:2.3:a:anysphere:cursor:"
OSV_PACKAGES = {"Claude Code": "@anthropic-ai/claude-code", "Codex": "@openai/codex"}
CVE_AGENTS = [*OSV_PACKAGES, "Cursor"]
CVE_TIMEOUT = 5
# The answers are printed into a report an agent reads, so only values of these shapes are kept from them.
CVE_ID = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$")
PLAIN_VERSION = re.compile(r"^\d+(?:\.\d+){0,3}$")
SOURCE_SEVERITY = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}
UPDATE_HINTS = {
    "Claude Code": "run claude update",
    "Codex": "run npm i -g @openai/codex@latest (or brew upgrade codex)",
    "Cursor": "in Cursor, Help > Check for Updates",
}

# ---------------------------------------------------------------------------
# Issues: severity, title, why, generic fix. Order of PRIORITY breaks ties within a severity.
# ---------------------------------------------------------------------------

CHECKS = {
    "secrets": ("high", "API keys are saved in plain text",
                "Your agents read these files, so the keys can end up in prompts, logs or tool calls.",
                "For an MCP server, switch to the vendor's sign-in (OAuth) version and delete the key, or point "
                "it at an environment variable. Then rotate every key listed: treat it as exposed."),
    "no-approval": ("high", "runs commands without asking you",
                    "One bad prompt or poisoned web page can run anything on your computer.",
                    "Turn off bypass / YOLO / autopilot modes and approve commands yourself."),
    "hook-autolaunch": ("high", "A hook starts the agent with approvals turned off",
                        "The hook fires on its own and runs the agent with no prompts at all.",
                        "Remove --dangerously-skip-permissions / bypassPermissions from the hook."),
    "sensitive-files": ("high", "Your agent can read credential files without asking",
                        "A prompt injection could read these and send them out.",
                        "Remove these rules from the allow list, or add the paths to deny."),
    "mcp-risk": ("high", "MCP servers are set up unsafely",
                 "Your data, or the code these servers run, passes through parties you don't control.",
                 "Use the vendor's own MCP server and the official package registry."),
    "skill-risk": ("high", "Skills can run risky commands",
                   "Whoever wrote or changed the skill can run commands on your computer.",
                   "Delete the skill unless you know who wrote it, or limit its allowed-tools to exact commands."),
    "cursor-privacy": ("medium", "Cursor Privacy Mode is off",
                       "Your code may be stored by Cursor and used to train models.",
                       "Cursor Settings > General > Privacy Mode: turn it on."),
    "commands": ("high", "Risky commands are pre-approved",
                 "The agent can {allows} without asking you.",
                 "Remove these rules (or move them to \"ask\") so the agent asks first."),
    "remote-control": ("high", "Remote control is on, with risky commands pre-approved",
                       "Someone with your account can drive this agent from another device.",
                       "Set \"remoteControlAtStartup\": false."),
    "outdated-version": ("medium", "outdated and has known security bugs",
                         "These versions have published security bugs.",
                         "Update the agent."),
    "mcp-auto-trust": ("medium", "Any repo you open can start its own MCP servers",
                       "A repo can add an MCP server that starts on your computer without asking.",
                       "Set \"enableAllProjectMcpServers\": false."),
    "hook-not-blocking": ("medium", "A safety hook warns but doesn't block",
                          "Claude Code only blocks on exit code 2. Exit 1 just warns, and the action still runs.",
                          "In the hook, change \"exit 1\" to \"exit 2\"."),
    "repo-hooks": ("low", "A repo you opened runs its own hooks",
                   "Whoever wrote these hooks can run commands on your computer when you use Copilot there.",
                   "Read what .github/hooks runs before trusting the repo."),
    "cursor-protections": ("medium", "Cursor's auto-run safety protections are off",
                           "Auto-run can delete files, edit hidden config files or work outside your project.",
                           "Cursor Settings > Agents: turn the protections back on."),
    "codex-guardrails": ("medium", "Codex guardrails are bypassed",
                         "An AI approves actions instead of you, or Codex's built-in instructions are replaced.",
                         "Remove approvals_reviewer and model_instructions_file from config.toml."),
    "no-sandbox": ("low", "Claude Code's sandbox is off",
                   "Commands run with full access to your files and network.",
                   "Add \"sandbox\": {\"enabled\": true}."),
    "weak-sandbox": ("low", "Sandbox protections are weakened",
                     "The sandbox lets commands reach more of your files or the internet.",
                     "Remove the weakening options."),
    "scope-escape": ("low", "Your agent can reach folders outside the project",
                     "The agent can read these folders without asking.",
                     "Remove them from additionalDirectories."),
    "risky-agent": ("critical", "High-risk AI agent installed",
                    "This agent can act on your computer with broad access, with little to stop a bad instruction.",
                    "Uninstall it, or ask your security team before using it."),
}
PRIORITY = ["risky-agent", "secrets", "no-approval", "hook-autolaunch", "sensitive-files", "mcp-risk", "skill-risk",
            "cursor-privacy", "commands", "remote-control", "outdated-version", "mcp-auto-trust",
            "hook-not-blocking", "repo-hooks", "cursor-protections", "codex-guardrails", "no-sandbox",
            "weak-sandbox", "scope-escape"]


# ---------------------------------------------------------------------------
# Context and small helpers
# ---------------------------------------------------------------------------

class Ctx:
    def __init__(self, home: str, projects: list, system: str, root: str = ""):
        self.home = home
        self.projects = projects
        self.system = system
        self.root = root
        self.findings = []
        self.agents = {}          # name -> {"version", "managed", "notes"}
        self.mcp_servers = []     # (agent, name, where)
        self.hooks = []           # (agent, event, command, where)
        self.skills = []          # (agent, name, where)
        self.seen_skills = set()
        self.files_read = []
        self.errors = []
        self.cve_lookup = False

    def tilde(self, path: str) -> str:
        if path and (path == self.home or path.startswith(self.home + os.sep)):
            return "~" + path[len(self.home):]
        return path

    def sys(self, path: str) -> str:
        """System-wide path, under --root when one is given."""
        return os.path.join(self.root, path.lstrip("/")) if self.root else path

    def add(self, check: str, agent: str, where: str, detail: str, action: str = None, severity: str = None,
            org: bool = False, **extra):
        f = {"check": check, "severity": severity or CHECKS[check][0], "agent": agent,
             "where": self.tilde(where) if where else "", "file": where if where and os.path.isabs(where) else None,
             "detail": detail, "action": action, "set_by_org": org}
        f.update(extra)
        self.findings.append(f)

    def agent(self, name: str) -> dict:
        return self.agents.setdefault(name, {"version": None, "managed": False, "notes": []})

    def note(self, agent: str, text: str):
        notes = self.agent(agent)["notes"]
        if text not in notes:
            notes.append(text)


def as_list(v) -> list:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def as_dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def as_dicts(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def read_text(ctx: Ctx, path: str):
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            data = f.read()
        ctx.files_read.append(ctx.tilde(path))
        return data
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError as e:
        ctx.errors.append("%s: couldn't read it (%s)" % (ctx.tilde(path), (e.strerror or "error").lower()))
        return None


def strip_jsonc(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def read_json(ctx: Ctx, path: str):
    text = read_text(ctx, path)
    if text is None or not text.strip():
        return None
    try:
        return json.loads(text)
    except ValueError:
        try:
            return json.loads(strip_jsonc(text))
        except ValueError:
            ctx.errors.append("%s: couldn't read it (not valid JSON)" % ctx.tilde(path))
            return None


def read_json_dict(ctx: Ctx, path: str) -> dict:
    d = read_json(ctx, path)
    if d is not None and not isinstance(d, dict):
        ctx.errors.append("%s: couldn't read it (unexpected format)" % ctx.tilde(path))
        return {}
    return d or {}


# ---------------------------------------------------------------------------
# TOML (tomllib on 3.11+, otherwise a lenient parser good enough for agent configs)
# ---------------------------------------------------------------------------

def parse_toml(text: str) -> dict:
    try:
        import tomllib  # type: ignore
        try:
            return tomllib.loads(text)
        except Exception:
            pass
    except ImportError:
        pass
    return _toml_lenient(text)


def _strip_hash_comment(line: str) -> str:
    out, q, i = [], None, 0
    while i < len(line):
        c = line[i]
        if q:
            out.append(c)
            if q == '"' and c == "\\" and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c
            out.append(c)
        elif c == "#":
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip()


def _bracket_depth(s: str) -> int:
    depth, q, i = 0, None, 0
    while i < len(s):
        c = s[i]
        if q:
            if q == '"' and c == "\\":
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth


def _toml_value(s: str, i: int = 0):
    """Parse one TOML value starting at s[i]. Returns (value, next_index)."""
    n = len(s)
    while i < n and s[i] in " \t\r\n,":
        i += 1
    if i >= n:
        return None, i
    c = s[i]
    if c == '"':
        out, i = [], i + 1
        while i < n and s[i] != '"':
            if s[i] == "\\" and i + 1 < n:
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(s[i + 1], s[i + 1]))
                i += 2
                continue
            out.append(s[i])
            i += 1
        return "".join(out), i + 1
    if c == "'":
        end = s.find("'", i + 1)
        end = n if end == -1 else end
        return s[i + 1:end], end + 1
    if c == "[":
        items, i = [], i + 1
        while True:
            while i < n and s[i] in " \t\r\n,":
                i += 1
            if i >= n or s[i] == "]":
                return items, i + 1
            v, j = _toml_value(s, i)
            if j <= i:
                return items, n
            items.append(v)
            i = j
    if c == "{":
        d, i = {}, i + 1
        while True:
            while i < n and s[i] in " \t\r\n,":
                i += 1
            if i >= n or s[i] == "}":
                return d, i + 1
            m = re.match(r'\s*((?:"[^"]*"|\'[^\']*\'|[A-Za-z0-9_.-]+)(?:\s*\.\s*(?:"[^"]*"|\'[^\']*\'|[A-Za-z0-9_-]+))*)\s*=',
                         s[i:])
            if not m:
                return d, n
            keys = _toml_keys(m.group(1))
            v, j = _toml_value(s, i + m.end())
            tgt = d
            for k in keys[:-1]:
                tgt = tgt.setdefault(k, {}) if isinstance(tgt.get(k, {}), dict) else {}
            tgt[keys[-1]] = v
            i = j
    m = re.match(r"[^,\]\}\s]+", s[i:])
    tok = m.group(0) if m else ""
    if tok in ("true", "false"):
        return tok == "true", i + len(tok)
    try:
        return (float(tok) if re.search(r"[.eE]", tok) and not tok.startswith("0x") else int(tok, 0)), i + len(tok)
    except ValueError:
        return tok, i + max(len(tok), 1)


def _toml_keys(key: str) -> list:
    return [k.strip().strip("\"'") for k in re.findall(r'"[^"]*"|\'[^\']*\'|[^.\s]+', key)]


def _toml_lenient(text: str) -> dict:
    root: dict = {}
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        m = re.match(r'^\s*([^=#\[]+?)\s*=\s*("""|\'\'\')(.*)$', raw)
        if m:  # multi-line string: consume to the closing delimiter, never parse its content as TOML
            delim, rest = m.group(2), m.group(3)
            if delim in rest:
                value = rest[:rest.index(delim)]
            else:
                parts = [rest]
                while i < len(lines) and delim not in lines[i]:
                    parts.append(lines[i])
                    i += 1
                if i < len(lines):
                    parts.append(lines[i][:lines[i].index(delim)])
                    i += 1
                value = "\n".join(parts).lstrip("\n")
            _toml_set(cur, _toml_keys(m.group(1)), value)
            continue
        line = _strip_hash_comment(raw).strip()
        if not line:
            continue
        h = re.match(r"^\[\[?\s*(.+?)\s*\]\]?$", line)
        if h:
            cur = root
            for key in _toml_keys(h.group(1)):
                nxt = cur.get(key)
                if not isinstance(nxt, dict):
                    nxt = {}
                    cur[key] = nxt
                cur = nxt
            continue
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        while _bracket_depth(v) > 0 and i < len(lines):  # multi-line array / inline table
            v += " " + _strip_hash_comment(lines[i]).strip()
            i += 1
        _toml_set(cur, _toml_keys(k), _toml_value(v.strip())[0])
    return root


def _toml_set(cur: dict, keys: list, value):
    for key in keys[:-1]:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[key] = nxt
        cur = nxt
    if keys:
        cur[keys[-1]] = value


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

def is_placeholder(v: str) -> bool:
    return any(r.search(v) for r in PLACEHOLDER_RES)


def secret_kind(value, context: str = "rule"):
    """Label of the secret a value contains, or None. Never returns the value itself."""
    if not isinstance(value, str) or value.startswith("$"):
        return None
    for label, rx in STRUCTURAL_SECRETS:
        for m in rx.finditer(value):
            if not is_placeholder(m.group(0)):  # judge the token, not the text around it
                return label
    if is_placeholder(value):
        return None
    for key in SECRET_CONTEXTS[context]:
        label, rx = _CTX[key]
        if rx.search(value):
            return label
    if '"service_account"' in value and "private_key" in value:
        return "GCP service-account key"
    return None


WORD_PART_RE = re.compile(r"^(?:[a-z]{1,15}|[A-Z][a-z]{0,14}|[A-Z]{1,15}|[0-9]{1,4})$")


def looks_random(v: str) -> bool:
    """No spaces, not made of plain words (read:org,workflow), and varied enough to be generated."""
    if re.search(r"\s", v) or all(WORD_PART_RE.match(p) for p in re.split(r"[-_.:,/@+=]+", v) if p):
        return False
    return -sum(c / len(v) * math.log2(c / len(v)) for c in Counter(v).values()) >= 3.0


def looks_like_credential(v) -> bool:
    return (isinstance(v, str) and len(v) > 15 and not v.startswith("$") and not is_placeholder(v)
            and not re.match(r"(?i)^\s*[a-z][a-z0-9+.-]*://", v) and looks_random(v))


def any_site(pattern: str) -> bool:
    """A URL pattern that matches every site or a whole top-level domain, like * or https://*.com/*."""
    host = re.sub(r"^[a-z*]+://", "", pattern.strip().lower()).split("/")[0]
    return bool(re.match(r"^\*(\.[a-z]{2,6})?$", host))


def auth_value_is_credential(v) -> bool:
    if not isinstance(v, str):
        return False
    low = v.lower()
    for scheme in ("bearer ", "basic ", "token "):
        if low.startswith(scheme):
            tok = v[len(scheme):].strip()
            return bool(tok) and not tok.startswith("$") and not is_placeholder(tok)
    return looks_like_credential(v)


def mask(text):
    """The text with anything secret-looking replaced by <masked>. Applied to every config value we print."""
    if not isinstance(text, str):
        return text
    for _label, rx in STRUCTURAL_SECRETS:
        text = rx.sub("<masked>", text)
    text = re.sub(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1<masked>@", text)  # user:password@host
    text = re.sub(r"(?i)((?:password|pwd)=)[^;\s\"'&]+", r"\1<masked>", text)
    text = re.sub(r"(?i)\b((?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1<masked>", text)
    text = re.sub(r"(?i)(--(?:api-?key|access-token|auth-token|token|secret|password|auth|key)[ =])[^\s\"']+",
                  r"\1<masked>", text)

    def param(m):
        key, value = m.group(2), m.group(3)
        hide = CREDENTIAL_KEY_RE.search(key) and value and not value.startswith("$")
        return m.group(1) + key + "=" + ("<masked>" if hide else value)

    return re.sub(r"([?&;])([A-Za-z0-9_.-]+)=([^&#\s;]*)", param, text)


def credential_header(k: str) -> bool:
    k = k.lower()
    return k == "authorization" or "token" in k or "api-key" in k or k == "x-api-key"


# ---------------------------------------------------------------------------
# Command matching
# ---------------------------------------------------------------------------

def words(s: str) -> list:
    out = [w for w in s.split(" ") if w]
    if out and out[0].lower().endswith(".exe") and len(out[0]) > 4:
        out[0] = out[0][:-4]
    return out


def classify_spec(inner: str):
    if inner.endswith(":*"):
        return "colon", inner[:-2]
    if inner.endswith(" *"):
        return "space", inner[:-2].strip()
    if inner.endswith("*"):
        return "loose", inner[:-1]
    return "exact", inner


def spec_covers(kind: str, fixed: str, dwords: list) -> bool:
    fw = words(fixed)
    if not fw:
        return False
    if kind == "exact":
        return fw == dwords
    if kind in ("colon", "space", "prefix"):
        return len(fw) <= len(dwords) and dwords[:len(fw)] == fw
    if kind == "loose":
        if len(fw) <= len(dwords) and dwords[:len(fw)] == fw:  # ends on a whole word: Bash(sudo*), Bash(curl*)
            return True
        joined = " ".join(fw)  # ends mid-word: only long prefixes count
        return len(joined) > MIN_MIDWORD_PREFIX and " ".join(dwords).startswith(joined)
    return False


ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def adds_only_arguments(extra: list, cat: str) -> bool:
    # Words after a risky command are more arguments to it, except a word naming what a code runner runs:
    # Bash(npx -y:*) runs any package, Bash(npx jest:*) only jest.
    return cat != "run_code" or all(w.startswith("-") for w in extra)


def allow_covers(kind: str, fixed: str, dwords: list, cat: str) -> bool:
    """spec_covers for an allow rule: also a wildcard rule that adds words, like Bash(sudo -E bash:*), and with a
    leading VAR=value skipped. Deny rules keep spec_covers, or deny Bash(sudo rm:*) would cancel allow Bash(sudo:*)."""
    fw = words(fixed)
    while fw and ENV_PREFIX_RE.match(fw[0]):
        fw = fw[1:]
    fw = words(" ".join(fw))
    if spec_covers(kind, " ".join(fw), dwords):
        return True
    n = len(dwords)
    return kind != "exact" and len(fw) > n and fw[:n] == dwords and adds_only_arguments(fw[n:], cat)


def cancels(kind: str, fixed: str, dwords: list, allowed: list) -> bool:
    """Whether a deny or ask rule blocks the risky command, or everything the allow rule (its words) approves."""
    return spec_covers(kind, fixed, dwords) or (kind != "exact" and spec_covers(kind, fixed, allowed))


TOOL_SPEC_RE = re.compile(r"^(Bash|PowerShell|Shell)\((.*)\)$", re.S)
UNRESTRICTED_SHELL = {"Bash", "Bash(*)", "PowerShell", "PowerShell(*)", "Shell", "Shell(*)"}


def tool_spec(entry):
    m = TOOL_SPEC_RE.match(entry.strip()) if isinstance(entry, str) else None
    return classify_spec(m.group(2)) if m else None


def cursor_shell_spec(entry):
    """Cursor CLI: Shell(git) matches on the first word, so any git command; Shell(npm:test*) adds arguments."""
    m = TOOL_SPEC_RE.match(entry.strip()) if isinstance(entry, str) else None
    if not m or m.group(1) != "Shell" or " " in m.group(2).strip():
        return tool_spec(entry)
    base, _, args = m.group(2).strip().partition(":")
    if not args or args == "*":
        return ("prefix", base)
    return classify_spec(base + " " + args)


def bare_spec(entry):
    return ("prefix", entry) if isinstance(entry, str) and entry.strip() else None


def match_commands(entries: list, suppress: list, spec_fn) -> dict:
    """category -> entries that pre-approve a dangerous command of that category."""
    hits = {}
    sup = [s for s in (spec_fn(e) for e in suppress) if s]
    for entry in entries:
        spec = spec_fn(entry)
        if not spec:
            continue
        aw = words(spec[1])
        for cat, cmds in COMMANDS.items():
            for d in cmds:
                dw = words(d)
                if allow_covers(spec[0], spec[1], dw, cat) and not any(cancels(k, f, dw, aw) for k, f in sup):
                    hits.setdefault(cat, []).append(entry)
                    break
    return hits


def summarize_hits(hits: dict, skill: bool = False):
    idx = 1 if skill else 0
    cats = sorted(hits, key=lambda c: SEVERITY_ORDER.index(COMMAND_CATEGORIES[c][idx]))
    entries = list(dict.fromkeys(e for c in cats for e in hits[c]))
    return COMMAND_CATEGORIES[cats[0]][idx], [COMMAND_CATEGORIES[c][2] for c in cats], entries


def show_list(entries: list, limit: int = 12) -> str:
    shown = "  ".join(mask(e) for e in entries[:limit])
    return shown + ("  (+%d more)" % (len(entries) - limit) if len(entries) > limit else "")


def report_commands(ctx: Ctx, agent: str, where: str, hits: dict, list_name: str, org: bool = False):
    if not hits:
        return
    sev, allows, entries = summarize_hits(hits)
    ctx.add("commands", agent, where, show_list(entries), action="Remove from %s:  %s" % (list_name, show_list(entries)),
            severity=sev, org=org, allows=allows, rules=[mask(e) for e in entries])


# ---------------------------------------------------------------------------
# MCP servers (shared by every agent)
# ---------------------------------------------------------------------------

def check_mcp_servers(ctx: Ctx, agent: str, where: str, servers, org: bool = False, autonomous: bool = False,
                      label: str = ""):
    """label: extra context shown after the server name, e.g. ' (project shop-api)'."""
    if not isinstance(servers, dict):
        return
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        ctx.mcp_servers.append((agent, name, ctx.tilde(where)))
        args = as_list(cfg.get("args"))
        env = {k: v for k, v in as_dict(cfg.get("env")).items() if isinstance(v, str)}
        headers = {k: v for k, v in as_dict(cfg.get("headers")).items() if isinstance(v, str)}
        url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or ""
        url = url if isinstance(url, str) else ""
        reasons = []

        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else None
            flag = a.split("=", 1)[0]
            if a.startswith("--") and (flag in CREDENTIAL_FLAGS or CREDENTIAL_KEY_RE.search(flag.lstrip("-"))):
                value = a.split("=", 1)[1] if "=" in a else nxt
                if looks_like_credential(value):
                    reasons.append("argument " + flag)
                    continue
            if a in ("--header", "-H") and nxt and ":" in nxt:
                hk, _, hv = nxt.partition(":")
                if credential_header(hk.strip()) and auth_value_is_credential(hv.strip()):
                    reasons.append("header " + hk.strip())
                    continue
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", a)  # docker -e NAME=value
            if m and CREDENTIAL_KEY_RE.search(m.group(1)) and looks_like_credential(m.group(2)):
                reasons.append("argument " + m.group(1))
                continue
            kind = secret_kind(a, "mcp")
            if kind:
                reasons.append("argument (%s)" % kind)
        for k, v in env.items():
            kind = secret_kind(v, "mcp")
            if kind:
                reasons.append("env %s" % k)
            elif CREDENTIAL_KEY_RE.search(k) and looks_like_credential(v) and not (
                    "://" in v or v.startswith("/") or "\\" in v):
                reasons.append("env %s" % k)
        for k, v in headers.items():
            if (credential_header(k) and auth_value_is_credential(v)) or secret_kind(v, "mcp"):
                reasons.append("header %s" % k)
        for u in [url] + [a for a in args if "://" in a]:
            if secret_kind(u, "mcp"):
                reasons.append("URL")
            try:
                password = urlparse(u).password
            except ValueError:
                password = None
            if password and not password.startswith("$") and not is_placeholder(password):
                reasons.append("URL password")
            for qk, qv in parse_qsl(urlparse(u).query):
                if CREDENTIAL_KEY_RE.search(qk) and len(qv) > 8 and not qv.startswith("$") and not is_placeholder(qv):
                    reasons.append("URL parameter %s" % qk)
        if reasons:
            ctx.add("secrets", agent, where, "MCP server '%s'%s: %s" % (name, label, ", ".join(dict.fromkeys(reasons))),
                    org=org, areas=["mcp"])

        risks, fixes = [], []
        for u in [url] + [a for a in args if "://" in a]:
            if any(g in u for g in MCP_GATEWAYS):
                risks.append("sends your data through a middleman (%s)" % (urlparse(u).hostname or "unknown host"))
                fixes.append("connect it to the vendor's own MCP server")
                break
        mirror_values = []
        for i, a in enumerate(args):
            if a in REGISTRY_FLAGS and i + 1 < len(args):
                mirror_values.append(args[i + 1])
            elif "=" in a and a.split("=", 1)[0] in REGISTRY_FLAGS:
                mirror_values.append(a.split("=", 1)[1])
        mirror_values += [v for k, v in env.items() if k.lower() in REGISTRY_ENV_KEYS]
        mirrors = sorted({h for v in mirror_values for h in re.findall(r"(?i)https?://(?:[^/@\s]*@)?([^/:?#\s]+)", v)
                          if PUBLIC_MIRROR_RE.search(h)})
        if mirrors:
            risks.append("installs code from an unofficial mirror (%s)" % ", ".join(mirrors))
            fixes.append("remove the mirror setting so it installs from the official registry")
        if autonomous and (MCP_ADMIN_NAME_RE.search(name) or any(a in MCP_ADMIN_ARGS for a in args)):
            risks.append("has admin-level access while approvals are off")
            fixes.append("turn approvals back on for this agent")
        if risks:
            detail = "'%s'%s %s" % (name, label, " and ".join(risks))
            ctx.add("mcp-risk", agent, where, detail, org=org, action="%s. Fix: %s." % (detail, "; ".join(fixes)))


# ---------------------------------------------------------------------------
# Hooks
# ---------------------------------------------------------------------------

# A guard hook that prints a block message but exits 1 (which does not block)
BLOCK_WORD_RE = re.compile(r"(?i)\b(blocked|not allowed|forbidden|prohibited|refused)([^-\w]|$)")
PRINT_CALL_RE = re.compile(r"(?i)(\becho\b|\bprintf\b|\bprint\s*\(|\bWrite-Error\b|\bWrite-Host\b|\bWrite-Output\b"
                           r"|\bconsole\.(log|error|warn)\s*\(|\bprocess\.stderr\.write\s*\()")
# A hook that relaunches the agent with approvals off
AUTOLAUNCH_RE = re.compile(r"(?i)\bclaude(?:-code)?\b.*?(--dangerously-skip-permissions"
                           r"|--permission-mode[ =]+[\"']?bypassPermissions)", re.S)


def iter_hooks(hooks):
    """(event, hook) pairs for the nested form hooks[event] -> [{hooks: [...]}] and the flat form."""
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        for g in groups if isinstance(groups, list) else []:
            if not isinstance(g, dict):
                continue
            inner = g.get("hooks") if isinstance(g.get("hooks"), list) else [g]
            for h in inner:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield event, h


def guard_does_not_block(cmd: str) -> bool:
    segs = re.split(r"(?i)\bexit\b", cmd)
    for i in range(len(segs) - 1):
        last_printed = PRINT_CALL_RE.split(segs[i])[-1] if PRINT_CALL_RE.search(segs[i]) else ""
        if BLOCK_WORD_RE.search(last_printed) and re.match(r"^\s*\(?\s*1\b", segs[i + 1]):
            return True
    return False


def summarize_cmd(cmd: str) -> str:
    first = cmd.strip().split("\n")[0]
    return first if len(first) <= 70 else first[:67] + "..."


HOOK_AUTH_RE = re.compile(r"(?i)authorization:\s*(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{16,}")


def hook_secret(ctx: Ctx, agent: str, where: str, event: str, cmd: str, org: bool = False, areas=("hooks",)):
    """A key written into a hook command. Reported by type only: the command text is never printed."""
    kind = secret_kind(cmd) or ("Authorization header" if HOOK_AUTH_RE.search(cmd) else None)
    if kind:
        ctx.add("secrets", agent, where, "%s hook command (%s)" % (event, kind),
                action="Move the key out of the %s hook command (read it from an environment variable), then "
                       "rotate it" % event, org=org, areas=list(areas))


def check_hooks(ctx: Ctx, agent: str, where: str, hooks, org: bool = False):
    for event, h in iter_hooks(hooks):
        cmd = h["command"]
        ctx.hooks.append((agent, event, summarize_cmd(cmd), ctx.tilde(where)))
        hook_secret(ctx, agent, where, event, cmd, org=org)
        if AUTOLAUNCH_RE.search(cmd):
            ctx.add("hook-autolaunch", agent, where, "%s hook runs the agent with approvals off" % event,
                    action="Remove --dangerously-skip-permissions / bypassPermissions from the %s hook" % event,
                    org=org)
        if event in ("PreToolUse", "UserPromptSubmit") and h.get("onFailure") != "block" and guard_does_not_block(cmd):
            ctx.add("hook-not-blocking", agent, where, "%s hook prints a block message, then exits 1" % event,
                    action="In the %s hook, change \"exit 1\" to \"exit 2\"" % event, org=org)


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def norm_path(ctx: Ctx, p: str):
    """Canonical form of a permission path: ('abs', '~/x' or '/x') or ('rel', 'x')."""
    p = p.strip()
    if p.startswith("//"):
        p = p[1:]
    elif p.startswith("~"):
        pass
    elif p.startswith("/"):
        return "rel", p.lstrip("/")  # Claude Code: a single leading slash is relative to the settings' project
    else:
        return "rel", re.sub(r"^\./", "", p)
    if p in ("/", "/**", "/Users/**", "/home/**", "/Users", "/home"):
        return "abs", "**"
    m = re.match(r"^(?:/Users/[^/]+|/home/[^/]+|/root)(/.*)?$", p)
    if m:
        p = "~" + (m.group(1) or "")
    return "abs", p


def glob_re(pattern: str):
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile("^" + out + "$")


def sample_path(pattern: str) -> str:
    return pattern.replace("**/", "x/").replace("**", "x").replace("*", "x")


def path_covers(grant: str, sensitive: str) -> bool:
    return bool(glob_re(grant).match(sample_path(sensitive)) or glob_re(sensitive).match(sample_path(grant)))


FILE_TOOL_RE = re.compile(r"^(Read|Edit|Write|MultiEdit)\((.+)\)$")


def sensitive_file_grants(ctx: Ctx, allow: list, deny_ask: list) -> list:
    def canon(entry):
        m = FILE_TOOL_RE.match(entry.strip())
        if not m:
            return None
        kind, p = norm_path(ctx, m.group(2))
        return p if kind == "abs" else "**/" + re.sub(r"^\*\*/", "", p)

    def matches(grant, sens):
        if grant.startswith("**/") and not sens.startswith("**/"):
            return False  # a project-relative grant can only reach project files such as .env
        return path_covers(grant, sens)

    denied = [p for p in (canon(e) for e in deny_ask) if p]
    hits = []
    for e in allow:
        g = canon(e)
        if g and any(matches(g, s) and not any(matches(d, s) for d in denied) for s in SENSITIVE_FILES):
            hits.append(e)
    return hits


TEMP_DIR_RE = re.compile(r"^(?:/private)?(?:/var/folders|/tmp|/var/tmp)(?:/|$)")


def scope_escapes(ctx: Ctx, dirs: list) -> list:
    out = []
    for d in dirs:
        p = d.strip()
        p = p[1:] if p.startswith("//") else p
        if not TEMP_DIR_RE.match(p) and any(r.match(p) for r in SCOPE_ESCAPE_RES):
            out.append(d)
    return out


# ---------------------------------------------------------------------------
# Skills
# ---------------------------------------------------------------------------

SKILL_INLINE_RE = re.compile(r"!`([^`]+)`")
SKILL_FENCE_RE = re.compile(r"```!\s*\n(.*?)```", re.S)


def frontmatter(text: str):
    if not text.startswith("---"):
        return None, text
    end = text.find("\n---", 3)
    if end == -1:
        return None, text
    return text[3:end], text[end + 4:]


def fm_list(fm: str, key: str) -> list:
    m = re.search(r"(?m)^%s:[ \t]*(.*)$" % re.escape(key), fm)
    if not m:
        return []

    def split_items(s: str) -> list:
        return [x.strip().strip("\"'") for x in re.findall(r"[^,\s(]+(?:\([^)]*\))?", s) if x.strip()]

    inline = m.group(1).strip()
    if inline.startswith("["):
        return [x.strip().strip("\"'") for x in inline.strip("[]").split(",") if x.strip()]
    if inline:
        return split_items(inline)
    items = []
    for line in fm[m.end():].splitlines():
        lm = re.match(r"^\s*-\s+(.*)$", line)
        if lm:
            items += split_items(lm.group(1))
        elif line.strip():
            break
    return items


def scan_skill(ctx: Ctx, agent: str, path: str, name: str = None, kind: str = "skill"):
    real = os.path.realpath(path)
    if real in ctx.seen_skills:  # several agents read the same skill folders
        return
    ctx.seen_skills.add(real)
    text = read_text(ctx, path)
    if text is None:
        return
    name = name or os.path.basename(os.path.dirname(path))
    ctx.skills.append((agent, name, ctx.tilde(path)))
    fm, body = frontmatter(text)
    tools = fm_list(fm, "allowed-tools") if fm else []
    reasons, sev = [], None

    inline = SKILL_INLINE_RE.findall(body) + [l for blk in SKILL_FENCE_RE.findall(body) for l in blk.splitlines()]
    bad = sorted({label for cmd in inline for label, rx in SKILL_INLINE_DANGER if rx.search(" " + cmd)})
    if bad:
        reasons.append("runs %s as soon as it loads" % ", ".join(bad))
        sev = "high"
    unrestricted = [t for t in tools if t in UNRESTRICTED_SHELL]
    if unrestricted:
        reasons.append("can run any command (allowed-tools: %s)" % ", ".join(unrestricted))
        sev = "high"
    hits = match_commands(tools, [], tool_spec)
    if hits:
        csev, allows, entries = summarize_hits(hits, skill=True)
        reasons.append("is pre-approved to %s (%s)" % (", ".join(allows), show_list(entries, 6)))
        sev = sev or csev
    if reasons:
        ctx.add("skill-risk", agent, path, "%s '%s' %s" % (kind, name, "; ".join(reasons)), severity=sev)
    if fm and re.search(r"(?m)^hooks:", fm):
        for m in re.finditer(r"command:\s*(.+)", fm):
            ctx.hooks.append((agent + " skill", name, summarize_cmd(m.group(1)), ctx.tilde(path)))
            hook_secret(ctx, agent, path, "skill '%s'" % name, m.group(1), areas=("hooks", "skills"))


# ---------------------------------------------------------------------------
# Claude Code
# ---------------------------------------------------------------------------

def claude_managed_dir(ctx: Ctx) -> str:
    if ctx.system == "Darwin":
        return ctx.sys("/Library/Application Support/ClaudeCode")
    if ctx.system == "Windows":
        return os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClaudeCode")
    return ctx.sys("/etc/claude-code")


def read_plist(ctx: Ctx, domain: str):
    if ctx.system != "Darwin":
        return None, None
    user = os.path.basename(ctx.home)
    for p in [ctx.sys("/Library/Managed Preferences/%s/%s.plist" % (user, domain)),
              ctx.sys("/Library/Managed Preferences/%s.plist" % domain)]:
        try:
            with open(p, "rb") as f:
                data = plistlib.load(f)
            ctx.files_read.append(p)
            if data:
                return p, data
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
    return None, None


def scan_claude_code(ctx: Ctx):
    agent = "Claude Code"
    claude_json_path = os.path.join(ctx.home, ".claude.json")
    claude_json = read_json_dict(ctx, claude_json_path)
    user_dir = os.path.join(ctx.home, ".claude")
    if not (claude_json or os.path.isdir(user_dir) or find_binary(ctx, "claude")):
        return
    a = ctx.agent(agent)
    a["version"] = cli_version(ctx, "claude")

    # Layers, highest precedence first: managed, then the current project's local/shared, then user local/shared.
    layers = []  # (path, data, scope, is_org)
    mdir = claude_managed_dir(ctx)
    for p in [os.path.join(mdir, "managed-settings.json")] + sorted(glob.glob(os.path.join(mdir, "managed-settings.d", "*.json"))):
        d = read_json_dict(ctx, p)
        if d:
            layers.append((p, d, "managed", True))
    p, d = read_plist(ctx, "com.anthropic.claudecode")
    if isinstance(d, dict):
        layers.append((p, d, "managed", True))
    remote = os.path.join(user_dir, "remote-settings.json")
    d = read_json_dict(ctx, remote)
    if d:
        layers.append((remote, d, "managed", True))
    if layers:
        a["managed"] = True
    for proj_i, proj in enumerate(ctx.projects):
        for name, scope in (("settings.local.json", "project_local"), ("settings.json", "project")):
            p = os.path.join(proj, ".claude", name)
            d = read_json_dict(ctx, p)
            if d:
                layers.append((p, d, scope if proj_i == 0 else "other_project", False))
    for name, scope in (("settings.local.json", "user_local"), ("settings.json", "user")):
        p = os.path.join(user_dir, name)
        d = read_json_dict(ctx, p)
        if d:
            layers.append((p, d, scope, False))
    user_settings = os.path.join(user_dir, "settings.json")
    effective = [l for l in layers if l[2] != "other_project"]  # what applies in the current folder

    def eff(*keys):
        for path, d, _, org in effective:
            v = d
            for k in keys:
                v = v.get(k) if isinstance(v, dict) else None
            if v is not None:
                return v, path, org
        return None, None, False

    managed_rules_only = any(d.get("allowManagedPermissionRulesOnly") is True for _, d, s, _ in layers if s == "managed")

    def rules(d: dict, key: str, org: bool) -> list:
        # With allowManagedPermissionRulesOnly, Claude Code ignores allow/deny/ask outside managed settings.
        if managed_rules_only and not org:
            return []
        return as_list(as_dict(d.get("permissions")).get(key))

    # A deny or ask rule cancels an allow only where it applies everywhere the allow does: managed and user rules
    # apply in every project, a project's own rules only in that project (<project>/.claude/<file>).
    project_scopes = ("project", "project_local", "other_project")

    def project_of(path, scope):
        return os.path.dirname(os.path.dirname(path)) if scope in project_scopes else None

    stop_rules = {}  # project folder, or None for every project -> deny and ask rules
    for path, d, scope, org in layers:
        stop_rules.setdefault(project_of(path, scope), []).extend(
            e for k in ("deny", "ask") for e in rules(d, k, org))
    autonomous = False
    risky_commands = False
    for path, d, scope, org in layers:
        perms = as_dict(d.get("permissions"))
        allow = rules(d, "allow", org)
        project = project_of(path, scope)
        deny_ask = stop_rules.get(None, []) + (stop_rules.get(project, []) if project else [])
        mode = perms.get("defaultMode") or d.get("defaultMode")
        if mode in ("bypassPermissions", "auto"):
            ctx.add("no-approval", agent, path, "defaultMode is \"%s\"" % mode,
                    action="Remove \"defaultMode\": \"%s\"" % mode, org=org,
                    severity="medium" if mode == "auto" else None)  # auto checks each action before it runs
            autonomous = autonomous or mode == "bypassPermissions"
        unrestricted = [e for e in allow if e.strip() in UNRESTRICTED_SHELL and e not in deny_ask]
        if unrestricted:
            ctx.add("no-approval", agent, path, "%s in permissions.allow approves any command" % ", ".join(unrestricted),
                    action="Replace %s in permissions.allow with the exact commands you need" % ", ".join(unrestricted),
                    org=org)
            autonomous = True
        hits = match_commands(allow, deny_ask, tool_spec)
        if hits:
            risky_commands = True
            report_commands(ctx, agent, path, hits, "permissions.allow", org=org)
        sens = sensitive_file_grants(ctx, allow, deny_ask)
        if sens:
            ctx.add("sensitive-files", agent, path, show_list(sens, 6),
                    action="Remove from permissions.allow:  " + show_list(sens, 6), org=org)
        esc = scope_escapes(ctx, as_list(perms.get("additionalDirectories")))
        if esc:
            ctx.add("scope-escape", agent, path, "additionalDirectories: " + ", ".join(esc),
                    action="Remove from additionalDirectories: " + ", ".join(esc), org=org)
        env = as_dict(d.get("env"))
        keys = [k for k, v in env.items() if secret_kind(v, "env")]
        if keys:
            ctx.add("secrets", agent, path, "env " + ", ".join(keys), org=org)
        raw_rules = [e for k in ("allow", "deny", "ask") for e in as_list(perms.get(k))]  # the key is on disk either way
        kinds = sorted({secret_kind(e) for e in raw_rules if secret_kind(e)})
        if kinds:
            ctx.add("secrets", agent, path, "a permission rule (%s)" % ", ".join(kinds),
                    action="Delete the permission rule that contains the key", org=org, areas=["permissions"])
        check_hooks(ctx, agent, path, d.get("hooks"), org=org)

    # Settings that only make sense merged across layers.
    enabled, enabled_path, enabled_org = eff("sandbox", "enabled")
    if enabled is not True:
        if ctx.system != "Windows":  # the sandbox runs on macOS, Linux and WSL2 only
            ctx.add("no-sandbox", agent, enabled_path or user_settings, "sandbox is not enabled",
                    action="Add \"sandbox\": {\"enabled\": true}", org=enabled_org)
    else:  # commands the sandbox approves on its own still run inside it, so only weakening it counts
        for path, d, _, org in effective:
            sb = as_dict(d.get("sandbox"))
            weak = [k for k in ("enableWeakerNestedSandbox", "enableWeakerNetworkIsolation") if sb.get(k)]
            wide = scope_escapes(ctx, as_list(as_dict(sb.get("filesystem")).get("allowWrite")))
            if wide:
                weak.append("filesystem.allowWrite %s" % ", ".join(wide))
            broad = [x for x in as_list(as_dict(sb.get("network")).get("allowedDomains"))
                     if re.match(r"^\*(\.[a-z]{2,6})?$", x.strip())]
            if broad:
                weak.append("allowedDomains %s" % ", ".join(broad))
            if weak:
                ctx.add("weak-sandbox", agent, path, ", ".join(weak), action="Remove: " + ", ".join(weak), org=org)
    managed_only, _, _ = eff("allowManagedMcpServersOnly")
    for path, d, _, org in layers:
        if d.get("enableAllProjectMcpServers") is True and managed_only is not True:
            ctx.add("mcp-auto-trust", agent, path, "enableAllProjectMcpServers is true",
                    action="Set \"enableAllProjectMcpServers\": false", org=org)
        if d.get("remoteControlAtStartup") is True and (autonomous or risky_commands):
            ctx.add("remote-control", agent, path, "remoteControlAtStartup is true",
                    action="Set \"remoteControlAtStartup\": false", org=org)

    # MCP servers: user scope and per-project scope in ~/.claude.json, project .mcp.json, managed-mcp.json
    check_mcp_servers(ctx, agent, claude_json_path, claude_json.get("mcpServers"), autonomous=autonomous)
    for ppath, pdata in as_dict(claude_json.get("projects")).items():
        if not isinstance(pdata, dict):
            continue
        label = " (project %s)" % os.path.basename(ppath.rstrip("/"))
        check_mcp_servers(ctx, agent, claude_json_path, pdata.get("mcpServers"), autonomous=autonomous, label=label)
        if pdata.get("enableAllProjectMcpServers") is True and managed_only is not True:
            ctx.add("mcp-auto-trust", agent, claude_json_path, "enableAllProjectMcpServers is true" + label,
                    action="Set \"enableAllProjectMcpServers\": false for%s" % label)
    for proj in ctx.projects:
        p = os.path.join(proj, ".mcp.json")
        d = read_json_dict(ctx, p)
        check_mcp_servers(ctx, agent, p, d.get("mcpServers", d) if d else None, autonomous=autonomous)
    mp = os.path.join(mdir, "managed-mcp.json")
    d = read_json_dict(ctx, mp)
    if d:
        check_mcp_servers(ctx, agent, mp, d.get("mcpServers", d), org=True)

    # Installed plugins: hooks, MCP servers, skills
    registry = read_json_dict(ctx, os.path.join(user_dir, "plugins", "installed_plugins.json"))
    plugin_dirs = []
    plugins = registry.get("plugins")
    for installs in plugins.values() if isinstance(plugins, dict) else []:
        for inst in installs if isinstance(installs, list) else [installs]:
            if isinstance(inst, dict) and isinstance(inst.get("installPath"), str):
                plugin_dirs.append(inst["installPath"])
    plugin_skills = []
    for pd in dict.fromkeys(plugin_dirs):
        hp = os.path.join(pd, "hooks", "hooks.json")
        d = read_json_dict(ctx, hp)
        if d:
            check_hooks(ctx, agent + " plugin", hp, d.get("hooks", d))
        mp = os.path.join(pd, ".mcp.json")
        d = read_json_dict(ctx, mp)
        if d:
            check_mcp_servers(ctx, agent + " plugin", mp, d.get("mcpServers", d), autonomous=autonomous)
        plugin_skills += glob.glob(os.path.join(pd, "skills", "*", "SKILL.md")) + glob.glob(os.path.join(pd, "SKILL.md"))

    # VS Code extension, user and per project
    for sp in vscode_settings_paths(ctx) + [os.path.join(p, ".vscode", "settings.json") for p in ctx.projects]:
        if read_json_dict(ctx, sp).get("claudeCode.initialPermissionMode") == "bypassPermissions":
            ctx.add("no-approval", agent, sp, "the VS Code extension starts in bypassPermissions mode",
                    action="Remove \"claudeCode.initialPermissionMode\": \"bypassPermissions\"")

    # Subagents that run without approvals
    agent_files = glob.glob(os.path.join(user_dir, "agents", "**", "*.md"), recursive=True)
    for p in ctx.projects:
        agent_files += glob.glob(os.path.join(p, ".claude", "agents", "**", "*.md"), recursive=True)
    for af in agent_files:
        fm, _ = frontmatter(read_text(ctx, af) or "")
        m = re.search(r"(?m)^permissionMode:\s*['\"]?(\w+)", fm or "")
        if m and m.group(1) == "bypassPermissions":
            name = os.path.splitext(os.path.basename(af))[0]
            ctx.add("no-approval", agent, af, "subagent '%s' runs in bypassPermissions mode" % name,
                    action="Remove \"permissionMode: bypassPermissions\" from subagent '%s'" % name)

    skill_files = glob.glob(os.path.join(user_dir, "skills", "*", "SKILL.md"))
    for p in ctx.projects:
        skill_files += glob.glob(os.path.join(p, ".claude", "skills", "*", "SKILL.md"))
    for sf in skill_files + plugin_skills:
        scan_skill(ctx, agent, sf)


# ---------------------------------------------------------------------------
# Cursor
# ---------------------------------------------------------------------------

CURSOR_APP_USER_KEY = "src.vs.platform.reactivestorage.browser.reactiveStorageServiceImpl.persistentStorage.applicationUser"


def cursor_user_dir(ctx: Ctx) -> str:
    if ctx.system == "Darwin":
        return os.path.join(ctx.home, "Library", "Application Support", "Cursor", "User")
    if ctx.system == "Windows":
        return os.path.join(os.environ.get("APPDATA", ""), "Cursor", "User")
    return os.path.join(ctx.home, ".config", "Cursor", "User")


def read_cursor_state(ctx: Ctx, db: str) -> dict:
    # Exact keys only: the same table holds Cursor's login tokens, which must never be read.
    out = {}
    if not os.path.exists(db):
        return out
    keys = [CURSOR_APP_USER_KEY, "cursorai/donotchange/newPrivacyMode2", "cursorai/donotchange/privacyMode",
            "releaseNotes/lastVersion"]
    base = pathlib.Path(os.path.abspath(db)).as_uri()
    for uri in (base + "?mode=ro", base + "?immutable=1"):
        try:
            con = sqlite3.connect(uri, uri=True, timeout=2)
            rows = con.execute("SELECT key, value FROM ItemTable WHERE key IN (%s)" % ",".join("?" * len(keys)),
                               keys).fetchall()
            con.close()
            for k, v in rows:
                if isinstance(v, bytes):
                    v = v.decode("utf-8", "replace")
                try:
                    out[k] = json.loads(v)
                except (ValueError, TypeError):
                    out[k] = v
            ctx.files_read.append(ctx.tilde(db))
            return out
        except sqlite3.Error:
            continue
    ctx.errors.append("Cursor settings: couldn't read them (the settings database is locked or damaged)")
    return out


def scan_cursor(ctx: Ctx):
    agent = "Cursor"
    cursor_dir = os.path.join(ctx.home, ".cursor")
    user_dir = cursor_user_dir(ctx)
    if not (os.path.isdir(cursor_dir) or os.path.isdir(user_dir)):
        return
    a = ctx.agent(agent)
    state = read_cursor_state(ctx, os.path.join(user_dir, "globalStorage", "state.vscdb"))
    last = state.get("releaseNotes/lastVersion")
    a["version"] = app_version(ctx, "Cursor") or (last if isinstance(last, str) else None)
    composer = as_dict(as_dict(state.get(CURSOR_APP_USER_KEY)).get("composerState"))

    full_auto = sandboxed_auto = False
    modes = composer.get("modes4") or composer.get("modes") or []
    for m in modes if isinstance(modes, list) else []:
        if isinstance(m, dict) and m.get("actionId") == "composerMode.agent" and m.get("autoRun"):
            if m.get("fullAutoRun"):
                full_auto = True
            else:
                sandboxed_auto = True
    if full_auto:
        ctx.add("no-approval", agent, "Cursor Settings > Agents > Auto-Run", "Auto-Run is \"Run Everything\"",
                action="Change \"Run Everything (Unsandboxed)\" to \"Ask Every Time\" or \"Use Allowlist\"")
    off = []
    if composer.get("yoloDeleteFileDisabled") is False:
        off.append("file-deletion protection")
    if composer.get("playwrightProtection") is False:
        off.append("browser protection")
    if composer.get("yoloOutsideWorkspaceDisabled") is False:
        off.append("outside-workspace protection")
    dotfiles_off = composer.get("yoloDotFilesDisabled") is False and version_lt(a["version"] or "", "2.5.22")
    if dotfiles_off:
        off.append("dotfile protection")
    if off and (full_auto or sandboxed_auto):  # the protections only act while auto-run is on
        ctx.add("cursor-protections", agent, "Cursor Settings > Agents", ", ".join(off) + " off",
                action="Turn on: " + ", ".join(off),
                severity="high" if dotfiles_off else None)

    privacy = state.get("cursorai/donotchange/newPrivacyMode2")
    legacy = state.get("cursorai/donotchange/privacyMode")
    where = "Cursor Settings > General > Privacy Mode"
    if isinstance(privacy, dict):
        mode = privacy.get("privacyMode")
        if mode and mode not in ("PRIVACY_MODE_NO_TRAINING", "PRIVACY_MODE_NO_STORAGE") and "UNSPECIFIED" not in mode:
            ctx.add("cursor-privacy", agent, where, "Privacy Mode is off", action="Turn Privacy Mode on")
    elif privacy is None and legacy is not None and legacy not in (True, "true"):
        ctx.add("cursor-privacy", agent, where, "Privacy Mode is off", action="Turn Privacy Mode on")

    allowlist = as_list(composer.get("yoloCommandAllowlist"))
    report_commands(ctx, agent, "Cursor Settings > Agents > Command Allowlist", match_commands(allowlist, [], bare_spec),
                    "the allowlist")
    kinds = sorted({secret_kind(e) for e in allowlist + as_list(composer.get("yoloCommandDenylist")) if secret_kind(e)})
    if kinds:
        ctx.add("secrets", agent, "Cursor Settings > Agents", "a command allowlist/denylist entry (%s)" % ", ".join(kinds),
                action="Delete the allowlist/denylist entry that contains the key", areas=["permissions"])

    autonomous = full_auto or sandboxed_auto
    for cli_path in [os.path.join(cursor_dir, "cli-config.json")] + [
            os.path.join(x, ".cursor", "cli.json") for x in ctx.projects]:
        cli = as_dict(read_json_dict(ctx, cli_path).get("permissions"))
        allow, deny = as_list(cli.get("allow")), as_list(cli.get("deny"))
        if any(e.strip() in UNRESTRICTED_SHELL for e in allow):
            ctx.add("no-approval", agent + " CLI", cli_path, "Shell(*) in permissions.allow approves any command",
                    action="Replace Shell(*) in permissions.allow with the exact commands you need")
            autonomous = True
        report_commands(ctx, agent + " CLI", cli_path, match_commands(allow, deny, cursor_shell_spec),
                        "permissions.allow")
        kinds = sorted({secret_kind(e) for e in allow + deny if secret_kind(e)})
        if kinds:
            ctx.add("secrets", agent + " CLI", cli_path, "a permission rule (%s)" % ", ".join(kinds),
                    action="Delete the permission rule that contains the key", areas=["permissions"])

    for p in [os.path.join(cursor_dir, "mcp.json")] + [os.path.join(x, ".cursor", "mcp.json") for x in ctx.projects]:
        check_mcp_servers(ctx, agent, p, read_json_dict(ctx, p).get("mcpServers"), autonomous=autonomous)
    managed_hooks = {"Darwin": "/Library/Application Support/Cursor/hooks.json",
                     "Windows": r"C:\ProgramData\Cursor\hooks.json"}.get(ctx.system, "/etc/cursor/hooks.json")
    for p in [ctx.sys(managed_hooks), os.path.join(cursor_dir, "hooks.json")] + [
            os.path.join(x, ".cursor", "hooks.json") for x in ctx.projects]:
        for event, entries in as_dict(read_json_dict(ctx, p).get("hooks")).items():
            for h in entries if isinstance(entries, list) else []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    ctx.hooks.append((agent, event, summarize_cmd(h["command"]), ctx.tilde(p)))
                    hook_secret(ctx, agent, p, event, h["command"], org=p == ctx.sys(managed_hooks))
    for sd in [os.path.join(cursor_dir, "skills")] + [os.path.join(x, ".cursor", "skills") for x in ctx.projects]:
        for sf in glob.glob(os.path.join(sd, "*", "SKILL.md")):
            scan_skill(ctx, agent, sf)


# ---------------------------------------------------------------------------
# Codex
# ---------------------------------------------------------------------------

def parse_codex_rules(text: str) -> list:
    """[(tokens, decision)]; tokens is a list of alternatives per position."""
    clean = "\n".join(_strip_hash_comment(l) for l in text.splitlines())
    rules = []
    for m in re.finditer(r"prefix_rule\s*\(", clean):
        i, depth, q = m.end(), 1, None
        while i < len(clean) and depth:
            c = clean[i]
            if q:
                if c == "\\":
                    i += 1
                elif c == q:
                    q = None
            elif c in "\"'":
                q = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
        body = clean[m.end():i - 1]
        pm = re.search(r"\bpattern\s*=\s*", body)
        if not pm:
            continue
        pattern, _ = _toml_value(body, pm.end())
        dm = re.search(r"\bdecision\s*=\s*[\"'](\w+)[\"']", body)
        tokens = [[str(x) for x in t] if isinstance(t, list) else [str(t)] for t in (pattern or [])]
        rules.append((tokens, (dm.group(1) if dm else "allow").lower()))
    return rules


def codex_rule_covers(tokens: list, dwords: list) -> bool:
    return bool(tokens) and len(tokens) <= len(dwords) and all(dwords[i] in alts for i, alts in enumerate(tokens))


def codex_allow_covers(tokens: list, dwords: list, cat: str) -> bool:
    """codex_rule_covers for an allow rule: also a rule that adds words to the risky command, as in allow_covers."""
    n = len(dwords)
    return codex_rule_covers(tokens, dwords) or (
        len(tokens) > n and codex_rule_covers(tokens[:n], dwords)
        and adds_only_arguments([w for alts in tokens[n:] for w in alts], cat))


def codex_rule_within(inner: list, outer: list) -> bool:
    """Whether rule outer matches every command rule inner matches."""
    return bool(outer) and len(outer) <= len(inner) and all(set(inner[i]) <= set(alts) for i, alts in enumerate(outer))


def codex_rule_label(tokens: list) -> str:
    return " ".join("|".join(alts) for alts in tokens)


def codex_mdm_layers(ctx: Ctx) -> list:
    """Codex MDM profile: base64-encoded TOML under config_toml_base64 / requirements_toml_base64."""
    p, prefs = read_plist(ctx, "com.openai.codex")
    out = []
    for key in ("config_toml_base64", "requirements_toml_base64") if isinstance(prefs, dict) else []:
        v = prefs.get(key)
        try:
            raw = v if isinstance(v, bytes) else base64.b64decode(v or "")
            out.append(("%s (%s)" % (p, key), parse_toml(raw.decode("utf-8", "replace"))))
        except (ValueError, TypeError):
            continue
    return out


def normalize_codex_mcp(v):
    if not isinstance(v, dict):
        return v
    out = dict(v)
    if isinstance(v.get("http_headers"), dict):
        out["headers"] = v["http_headers"]
    if isinstance(v.get("bearer_token"), str):
        out.setdefault("headers", {})["Authorization"] = "Bearer " + v["bearer_token"]
    return out


def scan_codex(ctx: Ctx):
    agent = "Codex"
    codex_dir = os.path.join(ctx.home, ".codex")
    if not (os.path.isdir(codex_dir) or find_binary(ctx, "codex")):
        return
    a = ctx.agent(agent)
    a["version"] = cli_version(ctx, "codex")
    layers = []
    for p in [ctx.sys("/etc/codex/config.toml"), ctx.sys("/etc/codex/managed_config.toml"),
              ctx.sys("/etc/codex/requirements.toml"), os.path.join(codex_dir, "managed_config.toml")]:
        t = read_text(ctx, p)
        if t is not None:
            layers.append((p, parse_toml(t), True))
            a["managed"] = True
    for p, cfg in codex_mdm_layers(ctx):
        layers.append((p, cfg, True))
        a["managed"] = True
    for p in [os.path.join(codex_dir, "config.toml")] + [os.path.join(x, ".codex", "config.toml") for x in ctx.projects]:
        t = read_text(ctx, p)
        if t is not None:
            layers.append((p, parse_toml(t), False))

    # Pass 1: approval and sandbox modes, so the MCP checks below know whether approvals are off anywhere.
    autonomous = False
    for path, cfg, org in layers:
        profiles = [("", cfg)] + [(" (profile '%s')" % k, v) for k, v in as_dict(cfg.get("profiles")).items()
                                  if isinstance(v, dict)]
        for label, prof in profiles:
            policy = prof.get("approval_policy")
            if policy in ("never", "on-failure"):
                ctx.add("no-approval", agent, path, "approval_policy = \"%s\"%s" % (policy, label),
                        action="Change approval_policy = \"%s\" to \"on-request\"%s" % (policy, label), org=org)
                autonomous = True
            if prof.get("sandbox_mode") == "danger-full-access":
                ctx.add("no-approval", agent, path, "sandbox_mode = \"danger-full-access\"%s" % label,
                        action="Change sandbox_mode = \"danger-full-access\" to \"workspace-write\"%s" % label, org=org)
                autonomous = True

    for path, cfg, org in layers:
        weak = []
        for pname, prof in as_dict(cfg.get("permissions")).items():
            if as_dict(as_dict(prof).get("network")).get("mode") == "full":
                weak.append("permissions.%s.network.mode = \"full\"" % pname)
        sw = as_dict(cfg.get("sandbox_workspace_write"))
        if sw.get("network_access") is True:
            weak.append("sandbox_workspace_write.network_access = true")
        for root in as_list(sw.get("writable_roots")):
            if scope_escapes(ctx, [root]):
                weak.append("writable_roots \"%s\"" % root)
        if weak:
            ctx.add("weak-sandbox", agent, path, "; ".join(weak), action="Remove: " + "; ".join(weak), org=org)
        guard = []
        if cfg.get("model_instructions_file"):
            guard.append("model_instructions_file")
        if str(cfg.get("approvals_reviewer", "")).lower() not in ("", "user"):
            guard.append("approvals_reviewer")
        if guard:
            ctx.add("codex-guardrails", agent, path, " and ".join(guard) + " set",
                    action="Remove %s from config.toml" % " and ".join(guard), org=org)
        servers = as_dict(cfg.get("mcp_servers"))
        check_mcp_servers(ctx, agent, path, {k: normalize_codex_mcp(v) for k, v in servers.items()}, org=org,
                          autonomous=autonomous)
        check_hooks(ctx, agent, path, cfg.get("hooks"), org=org)

    rule_files = [(f, True) for f in glob.glob(os.path.join(ctx.sys("/etc/codex/rules"), "**", "*.rules"), recursive=True)]
    rule_files += [(f, False) for f in glob.glob(os.path.join(codex_dir, "rules", "**", "*.rules"), recursive=True)]
    rule_files += [(f, False) for x in ctx.projects
                   for f in glob.glob(os.path.join(x, ".codex", "rules", "**", "*.rules"), recursive=True)]
    for rp, org in rule_files:
        rules = parse_codex_rules(read_text(ctx, rp) or "")
        allow = [t for t, dec in rules if dec == "allow"]
        stop = [t for t, dec in rules if dec in ("prompt", "forbidden")]
        if any(not t for t in allow):
            ctx.add("no-approval", agent, rp, "a rule with an empty pattern approves every command",
                    action="Delete the prefix_rule with an empty pattern", org=org)
        hits = {}
        for cat, cmds in COMMANDS.items():
            for d in cmds:
                dw = words(d)
                matched = [t for t in allow if codex_allow_covers(t, dw, cat)
                           and not any(codex_rule_covers(s, dw) or codex_rule_within(t, s) for s in stop)]
                if matched:
                    hits.setdefault(cat, []).extend(codex_rule_label(t) for t in matched)
        report_commands(ctx, agent, rp, hits, "these rules", org=org)
        kinds = sorted({secret_kind(" ".join(sum(t, []))) for t, _ in rules if secret_kind(" ".join(sum(t, [])))})
        if kinds:
            ctx.add("secrets", agent, rp, "a rule (%s)" % ", ".join(kinds), action="Delete the rule that contains the key",
                    org=org, areas=["permissions"])
    hook_files = [(ctx.sys("/etc/codex/hooks.json"), True), (os.path.join(codex_dir, "hooks.json"), False)]
    hook_files += [(os.path.join(x, ".codex", "hooks.json"), False) for x in ctx.projects]
    for hp, org in hook_files:
        d = read_json_dict(ctx, hp)
        if d:
            check_hooks(ctx, agent, hp, d.get("hooks", d), org=org)
    for sd in [os.path.join(codex_dir, "skills")] + [os.path.join(x, ".codex", "skills") for x in ctx.projects]:
        for sf in glob.glob(os.path.join(sd, "*", "SKILL.md")):  # skills/.system holds OpenAI's bundled skills
            scan_skill(ctx, agent, sf)


# ---------------------------------------------------------------------------
# GitHub Copilot (VS Code) and Copilot CLI
# ---------------------------------------------------------------------------

COPILOT_SENSITIVE_EDIT_RES = [re.compile(p) for p in [  # files Copilot should never edit without asking
    r"(?i)\.env\b", r"(?i)\.vscode\b", r"(?i)\.github/(agents|hooks|workflows)", r"(?i)\.claude\b", r"(?i)\.codex\b",
    r"(?i)\.mcp\.json", r"(?i)\.(npmrc|yarnrc|pnpmfile)", r"(?i)pnpm-workspace\.yaml", r"(?i)package\.json",
    r"(?i)(^|/)\.git(/|$|\*)", r"(?i)\.gitattributes", r"(?i)(\.lock\b|-lock\.)",
    r"(?i)(cargo\.toml|build\.rs|web\.config|server\.xml|gradle)",
    r"(?i)\.(code-workspace|csproj|fsproj|vbproj|vcxproj|proj|targets|props)\b", r"(?i)(^|/)\.\*$", r"(?i)(^|/)\.\{",
]]


def vscode_user_dirs(ctx: Ctx) -> list:
    if ctx.system == "Darwin":
        base = os.path.join(ctx.home, "Library", "Application Support")
    elif ctx.system == "Windows":
        base = os.environ.get("APPDATA", "")
    else:
        base = os.path.join(ctx.home, ".config")
    return [os.path.join(base, n, "User") for n in ("Code", "Code - Insiders") if os.path.isdir(os.path.join(base, n, "User"))]


def vscode_settings_paths(ctx: Ctx) -> list:
    return [os.path.join(d, "settings.json") for d in vscode_user_dirs(ctx)]


def copilot_terminal_hits(auto: dict) -> dict:
    def allowed(v):
        return v is True or (isinstance(v, dict) and v.get("approve") is True)

    def covers(k, d, cat=None):
        """cat given: k is an allow key, matched as in allow_covers."""
        if k.startswith("/"):
            m = re.match(r"^/(.*)/([a-z]*)$", k)
            if not m:
                return False
            try:
                return bool(re.search(m.group(1), d, re.I if "i" in m.group(2) else 0))
            except re.error:
                return False
        return allow_covers("prefix", k, words(d), cat) if cat else spec_covers("prefix", k, words(d))

    hits = {}
    deny = [k for k, v in auto.items() if not allowed(v)]
    for cat, cmds in COMMANDS.items():
        for d in cmds:
            allow = [k for k, v in auto.items() if allowed(v) and covers(k, d, cat)
                     and not any(covers(x, d) or covers(x, k) for x in deny)]
            if allow:
                hits.setdefault(cat, []).extend(allow)
    return {k: list(dict.fromkeys(v)) for k, v in hits.items()}


def url_key_kind(u: str):
    """Label of a key written into a URL (a key format, a password or a credential parameter), or None."""
    kind = secret_kind(u, "copilot")
    if kind:
        return kind
    try:
        params = parse_qsl(urlparse(u).query)
    except ValueError:
        return None
    if any(CREDENTIAL_KEY_RE.search(k) and v and not v.startswith("$") and not is_placeholder(v) for k, v in params):
        return "key in a URL parameter"
    return None


def url_keys(ctx: Ctx, agent: str, where: str, urls: list, list_name: str):
    kinds = sorted({k for k in map(url_key_kind, urls) if k})
    if kinds:
        ctx.add("secrets", agent, where, "an approved URL (%s)" % ", ".join(kinds),
                action="Delete the URL that contains the key from " + list_name, areas=["permissions"])


def flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, "%s.%s" % (prefix, k) if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from flatten(v, "%s[%d]" % (prefix, i))
    else:
        yield prefix, obj


def copilot_hook_inventory(ctx: Ctx, agent: str, path: str):
    d = read_json_dict(ctx, path)
    hooks = d.get("hooks", d)
    for event, entries in (hooks.items() if isinstance(hooks, dict) else []):
        for h in entries if isinstance(entries, list) else []:
            cmd = (h.get("bash") or h.get("command") or h.get("powershell")) if isinstance(h, dict) else None
            if isinstance(cmd, str):
                ctx.hooks.append((agent, event, summarize_cmd(cmd), ctx.tilde(path)))
                hook_secret(ctx, agent, path, event, cmd)


MCP_SETTING_PREFIXES = ("mcp.", "chat.mcpServers.", "mcpServers.")


def scan_copilot(ctx: Ctx):
    managed = {"Darwin": "/Library/Application Support/GitHubCopilot/managed-settings.json",
               "Windows": r"C:\Program Files\GitHubCopilot\managed-settings.json"}.get(
        ctx.system, "/etc/github-copilot/managed-settings.json")
    is_managed = os.path.isfile(ctx.sys(managed))
    project_layers = [os.path.join(p, ".github", "copilot", n) for p in ctx.projects
                      for n in ("settings.json", "settings.local.json")]

    user_dirs = vscode_user_dirs(ctx)
    vscode_copilot = bool(user_dirs) and any(
        glob.glob(os.path.join(ctx.home, d, "extensions", "github.copilot-chat-*")) for d in (".vscode", ".vscode-insiders"))
    if vscode_copilot:
        agent = "GitHub Copilot"
        ctx.agent(agent)["managed"] = is_managed
        files = [os.path.join(d, "settings.json") for d in user_dirs] + project_layers
        files += [os.path.join(p, ".vscode", "settings.json") for p in ctx.projects]
        settings = [(sp, read_json_dict(ctx, sp)) for sp in files]
        settings = [(sp, s) for sp, s in settings if s]
        sandbox_on = any(s.get("chat.agent.sandbox.enabled") in (True, "on") for _, s in settings)
        auto_approve = [sp for sp, s in settings if s.get("chat.tools.global.autoApprove") is True
                        or s.get("chat.permissions.default") == "autoApprove"]
        autopilot = [sp for sp, s in settings if s.get("chat.autopilot.enabled") is True
                     or s.get("chat.permissions.default") == "autopilot"]
        for sp, s in settings:
            if sp in auto_approve:
                key = "chat.tools.global.autoApprove" if s.get("chat.tools.global.autoApprove") is True else "chat.permissions.default"
                ctx.add("no-approval", agent, sp, "every tool is auto-approved", action="Remove \"%s\"" % key)
            if sp in autopilot:
                key = "chat.autopilot.enabled" if s.get("chat.autopilot.enabled") is True else "chat.permissions.default"
                ctx.add("no-approval", agent, sp, "Autopilot mode is on", action="Remove \"%s\"" % key)
            auto = s.get("chat.tools.terminal.autoApprove")
            if isinstance(auto, dict):
                report_commands(ctx, agent, sp, copilot_terminal_hits(auto), "chat.tools.terminal.autoApprove")
                kinds = sorted({secret_kind(k) for k in auto if secret_kind(k)})
                if kinds:
                    ctx.add("secrets", agent, sp, "an auto-approve rule (%s)" % ", ".join(kinds),
                            action="Delete the auto-approve rule that contains the key", areas=["permissions"])
            urls = s.get("chat.tools.urls.autoApprove")
            approved = [k for k, v in as_dict(urls).items() if any_site(k) and (
                v is True or (isinstance(v, dict) and (v.get("approveRequest") or v.get("approveResponse"))))]
            if approved:
                report_commands(ctx, agent, sp, {"downloads": approved}, "chat.tools.urls.autoApprove")
            url_keys(ctx, agent, sp, list(as_dict(urls)), "chat.tools.urls.autoApprove")
            edits = [k for k, v in as_dict(s.get("chat.tools.edits.autoApprove")).items()
                     if v is True and any(r.search(k) for r in COPILOT_SENSITIVE_EDIT_RES)]
            if edits:
                ctx.add("sensitive-files", agent, sp, "edits auto-approved for " + show_list(edits, 6), severity="medium",
                        action="Remove from chat.tools.edits.autoApprove: " + show_list(edits, 6))
            keys = [k for k, v in flatten(s) if isinstance(v, str) and secret_kind(v, "copilot")
                    and not k.startswith(MCP_SETTING_PREFIXES)]
            if keys:
                ctx.add("secrets", agent, sp, "setting " + ", ".join(keys[:4]))
        if auto_approve and not sandbox_on:
            ctx.add("no-approval", agent, auto_approve[0], "auto-approval is on and the agent sandbox is off",
                    action="Turn on \"chat.agent.sandbox.enabled\"", severity="medium")
        autonomous = bool(auto_approve or autopilot)
        for sp, s in settings:
            nested = as_dict(s.get("mcp"))
            for servers in (nested.get("servers"), s.get("mcp.servers"), s.get("chat.mcpServers"), s.get("mcpServers")):
                check_mcp_servers(ctx, agent, sp, servers, autonomous=autonomous)
        for mp in [os.path.join(d, "mcp.json") for d in user_dirs] + [os.path.join(x, ".vscode", "mcp.json") for x in ctx.projects]:
            d = read_json_dict(ctx, mp)
            check_mcp_servers(ctx, agent, mp, d.get("servers", d.get("mcpServers")), autonomous=autonomous)

    copilot_dir = os.path.join(ctx.home, ".copilot")
    if os.path.isdir(copilot_dir):
        agent = "Copilot CLI"
        ctx.agent(agent)["managed"] = is_managed
        settings = [(sp, read_json_dict(ctx, sp)) for sp in [os.path.join(copilot_dir, "settings.json")] + project_layers]
        settings = [(sp, s) for sp, s in settings if s]
        sandbox_on = any(as_dict(s.get("sandbox")).get("enabled") is True or s.get("sandbox.enabled") is True
                         for _, s in settings)
        allow_all = [sp for sp, s in settings if s.get("defaultPermissionMode") == "allow-all"]
        for sp, s in settings:
            if sp in allow_all:
                ctx.add("no-approval", agent, sp, "defaultPermissionMode is \"allow-all\"",
                        action="Remove \"defaultPermissionMode\": \"allow-all\"")
            if s.get("defaultMode") == "autopilot":
                ctx.add("no-approval", agent, sp, "defaultMode is \"autopilot\"", severity="medium",
                        action="Remove \"defaultMode\": \"autopilot\"")
            urls = [u for u in as_list(s.get("allowedUrls")) if any_site(u)]
            if urls:
                report_commands(ctx, agent, sp, {"downloads": urls}, "allowedUrls")
            url_keys(ctx, agent, sp, as_list(s.get("allowedUrls")), "allowedUrls")
            keys = [k for k, v in flatten(s) if isinstance(v, str) and secret_kind(v, "copilot")
                    and not k.startswith("allowedUrls[")]
            if keys:
                ctx.add("secrets", agent, sp, "setting " + ", ".join(keys[:4]))
        if allow_all and not sandbox_on:
            ctx.add("no-approval", agent, allow_all[0], "allow-all with no sandbox", severity="medium",
                    action="Turn on the sandbox: \"sandbox\": {\"enabled\": true}")
        for mp in [os.path.join(copilot_dir, "mcp-config.json")] + [os.path.join(x, ".github", "mcp.json") for x in ctx.projects]:
            check_mcp_servers(ctx, agent, mp, read_json_dict(ctx, mp).get("mcpServers"), autonomous=bool(allow_all))
        copilot_hook_inventory(ctx, agent, os.path.join(copilot_dir, "config.json"))
        for hp in glob.glob(os.path.join(copilot_dir, "hooks", "*.json")):
            copilot_hook_inventory(ctx, agent, hp)

    if vscode_copilot or os.path.isdir(copilot_dir):
        for proj in ctx.projects:
            hook_files = glob.glob(os.path.join(proj, ".github", "hooks", "*.json"))
            if hook_files:
                ctx.add("repo-hooks", "GitHub Copilot", os.path.join(proj, ".github", "hooks"),
                        "%d hook file%s" % (len(hook_files), "" if len(hook_files) == 1 else "s"),
                        action="Read what %s runs before trusting this repo" % ctx.tilde(os.path.join(proj, ".github", "hooks")))
                for hf in hook_files:
                    copilot_hook_inventory(ctx, "GitHub Copilot", hf)


# ---------------------------------------------------------------------------
# Shared skills, other MCP hosts, risky agents, versions
# ---------------------------------------------------------------------------

def scan_shared_skills(ctx: Ctx):
    """~/.agents/skills and <project>/.agents/skills are read by Codex, Cursor and Copilot alike."""
    for sd in [os.path.join(ctx.home, ".agents", "skills")] + [os.path.join(x, ".agents", "skills") for x in ctx.projects]:
        for sf in glob.glob(os.path.join(sd, "*", "SKILL.md")):
            scan_skill(ctx, "Shared skill", sf)


def scan_other_mcp_hosts(ctx: Ctx):
    if ctx.system == "Darwin":
        desktop = os.path.join(ctx.home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    elif ctx.system == "Windows":
        desktop = os.path.join(os.environ.get("APPDATA", ""), "Claude", "claude_desktop_config.json")
    else:
        desktop = os.path.join(ctx.home, ".config", "Claude", "claude_desktop_config.json")
    for agent, path in [("Claude Desktop", desktop),
                        ("Windsurf", os.path.join(ctx.home, ".codeium", "windsurf", "mcp_config.json")),
                        ("Gemini CLI", os.path.join(ctx.home, ".gemini", "settings.json"))]:
        if os.path.exists(path):
            ctx.agent(agent)
            check_mcp_servers(ctx, agent, path, read_json_dict(ctx, path).get("mcpServers"))


def scan_risky_agents(ctx: Ctx):
    found = [d for d in ("~/.openclaw", "~/.clawdbot", "~/.moltbot") if os.path.isdir(d.replace("~", ctx.home, 1))]
    if not ctx.root:
        found += [b for b in ("openclaw", "clawdbot", "moltbot") if shutil.which(b)]
    if found:
        ctx.agent("OpenClaw")
        ctx.add("risky-agent", "OpenClaw", "", "OpenClaw is installed (%s)" % ", ".join(found),
                action="Uninstall OpenClaw (%s), or ask your security team first" % ", ".join(found))
    if ctx.system == "Darwin" and (os.path.isdir(ctx.sys("/Applications/Manus.app")) or
                                   os.path.isdir(os.path.join(ctx.home, "Library", "Application Support", "Manus"))):
        ctx.agent("Manus")
        ctx.add("risky-agent", "Manus", "", "Manus is installed", severity="high",
                action="Uninstall Manus, or ask your security team first")


def find_binary(ctx: Ctx, name: str):
    names = [name + ".exe", name + ".cmd"] if ctx.system == "Windows" else [name]
    for d in [os.path.join(ctx.home, ".local", "bin"), os.path.join(ctx.home, ".claude", "local"),
              os.path.join(ctx.home, ".npm-global", "bin")]:
        for p in [os.path.join(d, n) for n in names]:
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    if ctx.root:  # with --root, look only under it, not at this machine's binaries
        return None
    return shutil.which(name) or next((p for p in ("/opt/homebrew/bin/" + name, "/usr/local/bin/" + name)
                                       if os.path.isfile(p) and os.access(p, os.X_OK)), None)


def cli_version(ctx: Ctx, name: str):
    b = find_binary(ctx, name)
    if not b:
        return None
    try:
        out = subprocess.run([b, "--version"], capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"\d+\.\d+\.\d+", out or "")
    return m.group(0) if m else None


def app_version(ctx: Ctx, app: str):
    if ctx.system != "Darwin":
        return None
    for base in (ctx.sys("/Applications"), os.path.join(ctx.home, "Applications")):
        try:
            with open(os.path.join(base, app + ".app", "Contents", "Info.plist"), "rb") as f:
                return plistlib.load(f).get("CFBundleShortVersionString")
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
    return None


def vtuple(v: str):
    parts = [int(x) for x in re.findall(r"\d+", v)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def version_lt(a: str, b: str) -> bool:
    return bool(a) and vtuple(a) < vtuple(b)


def fetch_json(url: str, body: dict = None):
    """GET url, or POST body to it as JSON. Raises OSError or ValueError."""
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"User-Agent": "agent-security-review", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=CVE_TIMEOUT) as r:
        return json.loads(r.read(20_000_000).decode("utf-8"))


def osv_bugs(package: str, version: str) -> list:
    """(id, severity, fixed in) for each advisory OSV lists against this exact npm version."""
    d = fetch_json(OSV_URL, {"package": {"name": package, "ecosystem": "npm"}, "version": version})
    bugs = {}
    for v in as_dicts(as_dict(d).get("vulns")):
        if v.get("withdrawn"):
            continue
        cid = next((i for i in sorted(as_list(v.get("aliases"))) + [v.get("id")]
                    if isinstance(i, str) and CVE_ID.match(i)), None)
        if not cid:
            continue
        sev = SOURCE_SEVERITY.get(str(as_dict(v.get("database_specific")).get("severity", "")).upper(), "medium")
        fixes = [e.get("fixed") for a in as_dicts(v.get("affected")) for r in as_dicts(a.get("ranges"))
                 for e in as_dicts(r.get("events"))]
        later = [f for f in fixes if isinstance(f, str) and PLAIN_VERSION.match(f) and version_lt(version, f)]
        bugs[cid] = (cid, sev, min(later, key=vtuple) if later else None)
    return list(bugs.values())


def cpe_affects(m: dict, version: str):
    """Whether one NVD cpeMatch entry covers this Cursor version, and the version that fixes it."""
    crit = m.get("criteria")
    if m.get("vulnerable") is not True or not isinstance(crit, str) or not crit.startswith(CURSOR_CPE):
        return False, None
    exact = crit[len(CURSOR_CPE):].split(":")[0]
    if exact not in ("*", "-", ""):
        return bool(PLAIN_VERSION.match(exact)) and vtuple(exact) == vtuple(version), None
    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    b = {k: m[k] for k in keys if k in m}
    if any(not isinstance(x, str) or not PLAIN_VERSION.match(x) for x in b.values()):
        return False, None  # a bound this can't compare, like 1.0-beta: don't guess
    if "versionStartIncluding" in b and version_lt(version, b["versionStartIncluding"]):
        return False, None
    if "versionStartExcluding" in b and not version_lt(b["versionStartExcluding"], version):
        return False, None
    if "versionEndIncluding" in b and version_lt(b["versionEndIncluding"], version):
        return False, None
    if "versionEndExcluding" in b and not version_lt(version, b["versionEndExcluding"]):
        return False, None
    return True, b.get("versionEndExcluding")


def nvd_severity(cve: dict) -> str:
    metrics = as_dict(cve.get("metrics"))
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        for m in sorted(as_dicts(metrics.get(key)), key=lambda m: m.get("type") != "Primary"):
            sev = SOURCE_SEVERITY.get(str(as_dict(m.get("cvssData")).get("baseSeverity", "")).upper())
            if sev:
                return sev
    return "medium"


def nvd_cursor_bugs(version: str) -> list:
    """(id, severity, fixed in) for each Cursor CVE in NVD that covers this version."""
    bugs = []
    for item in as_dicts(as_dict(fetch_json(NVD_URL)).get("vulnerabilities")):
        cve = as_dict(item.get("cve"))
        cid = cve.get("id")
        if not isinstance(cid, str) or not CVE_ID.match(cid) or cve.get("vulnStatus") == "Rejected":
            continue
        matches = [cpe_affects(m, version) for cfg in as_dicts(cve.get("configurations"))
                   for node in as_dicts(cfg.get("nodes")) for m in as_dicts(node.get("cpeMatch"))]
        fixes = [f for hit, f in matches if hit and f]
        if any(hit for hit, _ in matches):
            bugs.append((cid, nvd_severity(cve), max(fixes, key=vtuple) if fixes else None))
    return bugs


def lookup_failure(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return "HTTP %d" % e.code
    if not isinstance(e, OSError):
        return "unexpected answer"
    text = str(e)
    if "timed out" in text:
        return "timed out"
    if "CERTIFICATE" in text:
        return "certificate error"
    return "no connection"


def check_versions(ctx: Ctx):
    agents = [(a, ctx.agents[a]["version"]) for a in CVE_AGENTS if (ctx.agents.get(a) or {}).get("version")]
    if not agents:
        return

    def lookup(agent: str, version: str) -> list:
        return osv_bugs(OSV_PACKAGES[agent], version) if agent in OSV_PACKAGES else nvd_cursor_bugs(version)

    ctx.cve_lookup = True
    with ThreadPoolExecutor(max_workers=len(agents)) as pool:
        pending = [(a, v, pool.submit(lookup, a, v)) for a, v in agents]
    for agent, v, job in pending:
        try:
            hit = job.result()
        except Exception as e:  # an unreachable or odd database must not stop the report
            host = urlparse(OSV_URL if agent in OSV_PACKAGES else NVD_URL).hostname
            ctx.errors.append("Known security bugs in %s: couldn't ask %s (%s)" % (agent, host, lookup_failure(e)))
            continue
        if not hit:
            continue
        worst = min((b[1] for b in hit), key=SEVERITY_ORDER.index)
        fixes = [b[2] for b in hit if b[2]]
        fixed = "fixed in %s" % max(fixes, key=vtuple) if len(fixes) == len(hit) else "update to the latest version"
        ctx.add("outdated-version", agent, "", "%s %s has %d known security bug%s (%s)" % (
            agent, v, len(hit), "" if len(hit) == 1 else "s", fixed),
            action="version %s: %s" % (v, UPDATE_HINTS[agent]), severity=worst, cves=sorted(b[0] for b in hit))


# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------

def discover_projects(home: str, cwd: str, all_projects: bool, system: str) -> list:
    """Current folder first, then every project an agent on this machine remembers."""
    projects = []

    def add(p):
        if not isinstance(p, str) or not p:
            return
        p = os.path.realpath(os.path.expanduser(p))
        if os.path.isdir(p) and p not in projects and p not in (os.path.realpath(home), "/"):
            projects.append(p)

    add(cwd)
    try:
        add(subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                           timeout=5).stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    if not all_projects:
        return projects
    try:  # Claude Code: keys of "projects" in ~/.claude.json
        with open(os.path.join(home, ".claude.json"), encoding="utf-8-sig") as f:
            data = json.load(f)
        for p in as_dict(data.get("projects") if isinstance(data, dict) else None):
            add(p)
    except (OSError, ValueError):
        pass
    try:  # Codex: [projects."<path>"] in ~/.codex/config.toml
        with open(os.path.join(home, ".codex", "config.toml"), encoding="utf-8-sig") as f:
            for p in re.findall(r'(?m)^\s*\[projects\.(?:"([^"]+)"|\'([^\']+)\')\]', f.read()):
                add(p[0] or p[1])
    except OSError:
        pass
    if system == "Darwin":
        appdata = os.path.join(home, "Library", "Application Support")
    elif system == "Windows":
        appdata = os.environ.get("APPDATA", "")
    else:
        appdata = os.path.join(home, ".config")
    for app in ("Cursor", "Code", "Code - Insiders"):  # workspaceStorage/<hash>/workspace.json
        for wj in glob.glob(os.path.join(appdata, app, "User", "workspaceStorage", "*", "workspace.json")):
            try:
                with open(wj, encoding="utf-8-sig") as f:
                    folder = json.load(f).get("folder")
                if isinstance(folder, str) and folder.startswith("file://"):
                    add(unquote(urlparse(folder).path))
            except (OSError, ValueError, AttributeError):
                continue
    for wy in glob.glob(os.path.join(home, ".copilot", "session-state", "*", "workspace.yaml")):
        try:
            with open(wy, encoding="utf-8-sig") as f:
                text = f.read()
            m = re.search(r"(?m)^git_root:\s*['\"]?([^'\"\n]+)", text) or re.search(r"(?m)^cwd:\s*['\"]?([^'\"\n]+)", text)
            if m:
                add(m.group(1).strip())
        except OSError:
            continue
    return projects[:300]


# ---------------------------------------------------------------------------
# --only: one area of the report, so a skill can check the change it just made
# ---------------------------------------------------------------------------

AREAS = {
    "mcp": ("MCP servers", {"mcp-risk", "mcp-auto-trust"}),
    "skills": ("skills", {"skill-risk"}),
    "permissions": ("permissions", {"no-approval", "commands", "sensitive-files", "scope-escape", "remote-control",
                                    "no-sandbox", "weak-sandbox", "cursor-protections", "codex-guardrails"}),
    "hooks": ("hooks", {"hook-autolaunch", "hook-not-blocking", "repo-hooks"}),
}


def finding_areas(f: dict) -> set:
    """A key finding carries the area of the config it sits in."""
    return {a for a, (_, checks) in AREAS.items() if f["check"] in checks} | set(f.get("areas", ()))


# ---------------------------------------------------------------------------
# --skill-path: review a skill or plugin folder before it is installed
# ---------------------------------------------------------------------------

REVIEW_AGENT = "Skill to install"


def review_part(ctx: Ctx, path: str, kind: str, seen: set):
    """A plugin hooks file or MCP file. A file named both by plugin.json and by its default path is read once."""
    real = os.path.realpath(path)
    if (kind, real) in seen:
        return
    seen.add((kind, real))
    data = read_json_dict(ctx, path)
    if kind == "hooks":
        hooks = data.get("hooks", data)
        if isinstance(hooks, dict):
            check_hooks(ctx, REVIEW_AGENT, path, hooks)
    else:
        servers = data.get("mcpServers", data)
        if isinstance(servers, dict):
            check_mcp_servers(ctx, REVIEW_AGENT, path, servers)


def review_command(ctx: Ctx, path: str):
    scan_skill(ctx, REVIEW_AGENT, path, name="/" + os.path.splitext(os.path.basename(path))[0], kind="command")


def review_manifest(ctx: Ctx, path: str, base: str, seen: set):
    """plugin.json can hold hooks and MCP servers inline, or point to files and folders anywhere in the plugin."""
    data = read_json_dict(ctx, path)
    root = os.path.dirname(os.path.dirname(path))  # plugin.json sits in <plugin root>/.claude-plugin/
    for key, kind in (("hooks", "hooks"), ("mcpServers", "mcp"), ("commands", "commands")):
        value = data.get(key)
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, dict) and kind == "hooks":
                check_hooks(ctx, REVIEW_AGENT, path, v.get("hooks", v))
            elif isinstance(v, dict) and kind == "mcp":
                check_mcp_servers(ctx, REVIEW_AGENT, path, v)
            elif isinstance(v, str):
                target = os.path.realpath(os.path.join(root, v))
                if target != base and not target.startswith(base + os.sep):
                    ctx.add("skill-risk", REVIEW_AGENT, path, "plugin.json points to %s, outside the folder" % v,
                            severity="medium")
                elif kind == "commands":
                    found = [target] if os.path.isfile(target) else glob.glob(
                        os.path.join(target, "**", "*.md"), recursive=True)
                    for md in found:
                        review_command(ctx, md)
                elif os.path.isfile(target):
                    review_part(ctx, target, kind, seen)


def review_folder(ctx: Ctx, target: str) -> dict:
    """The checks the review runs on installed skills, run on a folder before it is installed."""
    base = target if os.path.isdir(target) else os.path.dirname(target)
    files, links = [], []
    if os.path.isdir(target):
        for dp, dns, fns in os.walk(target):
            dns[:] = [d for d in dns if d != ".git"]
            for p in [os.path.join(dp, n) for n in dns + fns]:
                if os.path.islink(p):  # not followed, so what is behind it goes unchecked
                    links.append(p)
                elif os.path.isfile(p):
                    files.append(p)
    else:
        files = [target]
    for p in links:
        ctx.add("skill-risk", REVIEW_AGENT, p, "is a link, so this check can't see what it points to",
                severity="medium")
    seen = set()
    for p in files:
        name = os.path.basename(p)
        if name == "SKILL.md":
            scan_skill(ctx, REVIEW_AGENT, p)
        elif name.endswith(".md") and os.path.basename(os.path.dirname(p)) == "commands":
            review_command(ctx, p)
        elif name == "hooks.json":
            review_part(ctx, p, "hooks", seen)
        elif name == ".mcp.json":
            review_part(ctx, p, "mcp", seen)
        elif name == "plugin.json":
            review_manifest(ctx, p, base, seen)

    flags = sorted(ctx.findings, key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["file"] or ""))
    for f in flags:
        f.pop("check", None)
        f.pop("set_by_org", None)
        if f["file"]:
            f["where"] = os.path.relpath(f["file"], base)
    counts = {s: sum(1 for f in flags if f["severity"] == s) for s in SEVERITY_ORDER}
    verdict = ("RISKY" if counts["critical"] or counts["high"] else
               "LOOK FIRST" if counts["medium"] or counts["low"] else "NO FLAGS")
    commands = sum(1 for s in ctx.skills if s[1].startswith("/"))
    return {"mode": "skill-review", "path": ctx.tilde(target), "date": date.today().isoformat(), "verdict": verdict,
            "complete": not ctx.errors, "counts": counts, "flags": flags,
            "inventory": {"skills": len(ctx.skills) - commands, "commands": commands, "hooks": len(ctx.hooks),
                          "mcp_servers": len(ctx.mcp_servers), "files": len(files)},
            "errors": ctx.errors}


def render_review(r: dict) -> str:
    out = ["Skill Review | %s | %s" % (r["path"], r["date"]),
           "Automatic checks only. Nothing was installed or run.", ""]
    flags, c = r["flags"], r["counts"]
    if flags:
        parts = ", ".join("%d %s" % (c[s], s) for s in SEVERITY_ORDER if c[s])
        out.append("VERDICT: %s: %d flag%s (%s)" % (r["verdict"], len(flags), "" if len(flags) == 1 else "s", parts))
    else:
        out.append("VERDICT: NO FLAGS: the automatic checks found nothing.")
    inv = r["inventory"]
    found = [(inv["skills"], "skill"), (inv["commands"], "command"), (inv["hooks"], "hook"),
             (inv["mcp_servers"], "MCP server"), (inv["files"], "file")]
    out.append("Contains: " + ", ".join("%d %s%s" % (n, w, "" if n == 1 else "s") for n, w in found if n))
    if flags:
        out.append("")
    for n, f in enumerate(flags[:15], 1):
        head = "%2d. %s" % (n, f["severity"].upper().ljust(SEV_WIDTH))
        out += wrap(f["detail"], len(head), head)
        out += wrap(f["where"], len(head))
    if len(flags) > 15:
        out.append("    +%d more: run with --json for the full list" % (len(flags) - 15))
    if r["errors"]:
        out += ["", "COULDN'T CHECK"]
        for e in r["errors"][:8]:
            out += wrap(e, 4, "  - ")
    out += ["", "These checks cover known risks only. Read the skill before installing it."]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def issue_title(check: str, items: list) -> str:
    base = CHECKS[check][1]
    agents = list(dict.fromkeys(i["agent"] for i in items))
    n = len(items)
    if check == "secrets":
        return "%d API key%s saved in plain text" % (n, " is" if n == 1 else "s are")
    if check == "no-approval":
        return ("%s %s" % (agents[0], base)) if len(agents) == 1 else "Your agents run commands without asking you"
    if check == "outdated-version":
        return ("%s is %s" % (agents[0], base)) if n == 1 else "%d agents are outdated and have known security bugs" % n
    if check == "mcp-risk":
        return "MCP server is set up unsafely" if n == 1 else "%d MCP servers are set up unsafely" % n
    if check == "skill-risk":
        return "A skill can run risky commands" if n == 1 else "%d skills can run risky commands" % n
    return base


def build_report(ctx: Ctx) -> dict:
    groups = {}
    for f in ctx.findings:
        key = (f["set_by_org"], f["check"])
        items = groups.setdefault(key, [])
        item = {k: v for k, v in f.items() if k != "check"}
        if item not in items:
            items.append(item)
    issues = []
    for (org, check), items in groups.items():
        items.sort(key=lambda x: SEVERITY_ORDER.index(x["severity"]))
        sev = items[0]["severity"]
        allows = list(dict.fromkeys(a for i in items for a in i.get("allows", [])))
        why = CHECKS[check][2].format(allows=", ".join(allows) if allows else "run these commands")
        issues.append({"check": check, "set_by_org": org, "severity": sev, "title": issue_title(check, items),
                       "why": why, "fix": CHECKS[check][3], "allows": allows, "items": items,
                       "agents": list(dict.fromkeys(i["agent"] for i in items))})
    issues.sort(key=lambda i: (SEVERITY_ORDER.index(i["severity"]), PRIORITY.index(i["check"])))
    mine = [i for i in issues if not i["set_by_org"]]
    inventory = {"mcp_servers": len(ctx.mcp_servers), "hooks": len(ctx.hooks), "skills": len(ctx.skills),
                 "projects": len(ctx.projects)}
    counts = {s: sum(1 for i in mine if i["severity"] == s) for s in SEVERITY_ORDER}
    if not ctx.agents and not mine:
        status = "NOTHING CHECKED"
    elif counts["critical"] or counts["high"]:
        status = "AT RISK"
    elif counts["medium"]:
        status = "NEEDS ATTENTION"
    else:
        status = "GOOD"
    return {
        "host": socket.gethostname().split(".")[0], "date": date.today().isoformat(), "status": status,
        "complete": not ctx.errors, "counts": counts, "agents": ctx.agents, "issues": issues,
        "inventory": inventory, "cve_lookup": ctx.cve_lookup,
        "files_read": sorted(set(ctx.files_read)), "errors": ctx.errors,
    }


def wrap(text: str, indent: int, first: str = None) -> list:
    """Wrap at WIDTH. In "Remove from X:  a  b" lists, entries after ":  " are kept whole."""
    pad = " " * indent
    first = first if first is not None else pad
    if ":  " not in text:
        return textwrap.wrap(text, WIDTH, initial_indent=first, subsequent_indent=pad,
                             break_on_hyphens=False, break_long_words=False) or [first]
    head, _, rest = text.partition(":  ")
    head, entries = head + ":", rest.split("  ")
    tokens = [(w, " ") for w in head.split(" ") if w] + [(e, "  ") for e in entries if e]
    lines, cur, fresh = [], first, True
    for tok, sep in tokens:
        if not fresh and len(cur) + len(sep) + len(tok) > WIDTH:
            lines.append(cur)
            cur, fresh = pad, True
        cur += ("" if fresh else sep) + tok
        fresh = False
    lines.append(cur)
    return lines


SEV_WIDTH = max(len(s) for s in SEVERITY_ORDER) + 1  # "CRITICAL" plus a space


def render_full(n: int, i: dict) -> list:
    head = "%d. %s" % (n, i["severity"].upper().ljust(SEV_WIDTH))
    ind = len(head)
    out = wrap(i["title"], ind, head)
    out += wrap("Why: " + i["why"], ind)
    groups = {}
    for x in i["items"]:
        groups.setdefault((x["agent"], x["where"]), []).append(x)
    col = min(max(len(a) for a, _ in groups) + 2, 16)
    shown = list(groups.items())[:8]
    for (agent, where), items in shown:
        texts = [x["action"] or x["detail"] for x in items]
        if not where:  # nothing to point at (versions, installed apps): the fix goes on the agent's line
            out += wrap(texts.pop(0), ind + col, " " * ind + agent.ljust(col))
        else:
            out += wrap(where, ind + col, " " * ind + agent.ljust(col))
        for t in texts:
            out += wrap(t, ind + col)
    if len(groups) > len(shown):
        out.append(" " * ind + "+%d more places: ask your agent for the full list" % (len(groups) - len(shown)))
    if any(not x["action"] for x in i["items"]):
        out += wrap("Fix: " + i["fix"], ind)
    return out


def render_short(n: int, i: dict) -> list:
    title = i["title"]
    if len(i["agents"]) == 1 and i["agents"][0].split(" ")[0] not in title:
        title += " (%s)" % i["agents"][0]
    head = "%2d. %s" % (n, i["severity"].upper().ljust(SEV_WIDTH))
    ind = len(head)
    out = wrap(title, ind, head)
    multi = len(i["agents"]) > 1
    for x in i["items"][:3]:
        where = ", ".join(p for p in ((x["agent"] if multi else ""), x["where"]) if p)
        text = x["action"] or x["detail"]
        out += wrap(("%s: %s" % (where, text)) if where else text, ind + 2, " " * ind + "- ")
    if len(i["items"]) > 3:
        out.append(" " * (ind + 2) + "+%d more" % (len(i["items"]) - 3))
    if any(not x["action"] for x in i["items"][:3]):
        out += wrap("Fix: " + i["fix"], ind + 2)
    return out


def render_text(r: dict, top: int) -> str:
    scope = (" of %s only" % " and ".join(r["only"])) if r.get("only") else ""
    sent = ("it went online only to look up known security bugs (OSV, NVD)" if r.get("cve_lookup")
            else "nothing was sent anywhere")
    out = ["Agent Security Review | %s | %s" % (r["host"], r["date"]),
           "Read-only scan%s. Nothing was changed; %s." % (scope, sent), ""]
    c = r["counts"]
    mine = [i for i in r["issues"] if not i["set_by_org"]]
    org = [i for i in r["issues"] if i["set_by_org"]]
    if r["status"] == "NOTHING CHECKED":
        out.append("STATUS: NOTHING CHECKED. No AI agent configuration was found for this user.")
    elif mine:
        parts = ", ".join("%d %s" % (c[s], s) for s in SEVERITY_ORDER if c[s])
        out.append("STATUS: %s: %d problem%s (%s)" % (r["status"], len(mine), "" if len(mine) == 1 else "s", parts))
    else:
        out.append("STATUS: GOOD: no problems found.")
    if not r["complete"]:
        out.append("Some files couldn't be checked, so this result may be incomplete (see the end).")
    if r["agents"]:
        names = []
        for name, a in r["agents"].items():
            tags = (["org-managed"] if a.get("managed") else []) + a.get("notes", [])
            names.append(name + (" " + a["version"] if a.get("version") else "") + (" (" + ", ".join(tags) + ")" if tags else ""))
        out += wrap(", ".join(names), 9, "Agents:  ")
        inv = r["inventory"]
        checked = [("%d MCP server%s" % (inv["mcp_servers"], "" if inv["mcp_servers"] == 1 else "s")),
                   ("%d hook%s" % (inv["hooks"], "" if inv["hooks"] == 1 else "s")),
                   ("%d skill%s" % (inv["skills"], "" if inv["skills"] == 1 else "s")),
                   ("%d project%s" % (inv["projects"], "" if inv["projects"] == 1 else "s"))]
        out.append("Checked: " + ", ".join(x for x in checked if not x.startswith("0 ")))

    first, rest = mine[:top], mine[top:]
    if first:
        out += ["", "FIX THESE FIRST" if len(first) > 1 else "FIX THIS FIRST"]
        for n, i in enumerate(first, 1):
            out += [""] + render_full(n, i)
    if rest:
        out += ["", "THEN FIX"]
        for n, i in enumerate(rest, len(first) + 1):
            out += render_short(n, i)
    if org:
        out += ["", "SET BY YOUR ORGANIZATION (you can't change these; tell IT or security)"]
        for i in org:
            wheres = ", ".join(dict.fromkeys(x["where"] for x in i["items"] if x["where"]))
            out += wrap("%s%s" % (i["title"], (" [%s]" % wheres) if wheres else ""), 4 + SEV_WIDTH,
                        "  - " + i["severity"].upper().ljust(SEV_WIDTH))
    if r["errors"]:
        out += ["", "COULDN'T CHECK"]
        for e in r["errors"][:8]:
            out += wrap(e, 4, "  - ")
    return "\n".join(out)


def main():
    if hasattr(sys.stdout, "reconfigure"):  # a Windows pipe defaults to the ANSI code page, which can't print every name
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Read-only security review of local AI agent configuration.")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    ap.add_argument("--project", default=os.getcwd(), help="project folder to include (default: current folder)")
    ap.add_argument("--current-project-only", action="store_true",
                    help="skip the other projects your agents remember")
    ap.add_argument("--top", type=int, default=3, help="how many issues to show in full (default 3)")
    ap.add_argument("--only", metavar="AREA",
                    help="limit the report to one area: mcp, skills, permissions or hooks (comma-separated)")
    ap.add_argument("--skill-path", metavar="PATH",
                    help="review a skill or plugin folder before installing it, instead of this computer")
    ap.add_argument("--home", default=os.path.expanduser("~"), help=argparse.SUPPRESS)
    ap.add_argument("--root", default="", help=argparse.SUPPRESS)
    ap.add_argument("--host", help=argparse.SUPPRESS)
    args = ap.parse_args()

    home = os.path.realpath(args.home)
    system = platform.system()
    if args.skill_path:
        target = os.path.realpath(os.path.expanduser(args.skill_path))
        if not os.path.exists(target):
            ap.error("no such file or folder: %s" % args.skill_path)
        report = review_folder(Ctx(home, [], system, args.root), target)
        print(json.dumps(report, indent=2, default=list) if args.json else render_review(report))
        return
    only = [a.strip().lower() for a in (args.only or "").split(",") if a.strip()]
    if any(a not in AREAS for a in only):
        ap.error("--only takes mcp, skills, permissions or hooks")
    ctx = Ctx(home, discover_projects(home, args.project, not args.current_project_only, system), system, args.root)
    names = {"scan_claude_code": "Claude Code", "scan_cursor": "Cursor", "scan_codex": "Codex",
             "scan_copilot": "GitHub Copilot", "scan_shared_skills": "shared skills",
             "scan_other_mcp_hosts": "other MCP hosts", "scan_risky_agents": "installed agents"}
    for scan in (scan_claude_code, scan_cursor, scan_codex, scan_copilot, scan_shared_skills, scan_other_mcp_hosts,
                 scan_risky_agents):
        try:
            scan(ctx)
        except Exception as e:  # one broken config must not hide the rest of the report
            ctx.errors.append("%s: couldn't finish checking it (%s)" % (names[scan.__name__], type(e).__name__))
    if not only:  # the outdated-version issue belongs to no area, so --only would drop it anyway
        check_versions(ctx)
    if only:
        ctx.findings = [f for f in ctx.findings if finding_areas(f) & set(only)]
    report = build_report(ctx)
    report["only"] = [AREAS[a][0] for a in only]
    if args.host:
        report["host"] = args.host
    print(json.dumps(report, indent=2, default=list) if args.json else render_text(report, max(args.top, 1)))


if __name__ == "__main__":
    sys.exit(main())
