# Linux lab migration and resume

The immutable Vul4Py benchmark pin used by every command below is the full
40-character SHA `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`.

The current Codex session has no authorized Ubuntu VM. Run the following from
an operator-controlled Ubuntu VM and a Windows transfer shell. These commands
transfer the already prepared workspace; they do not rerun `prepare.py`.

On the Ubuntu VM, install only the required host tools:

```bash
sudo apt-get update
sudo apt-get install -y git python3 python3-venv docker.io rsync
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
docker info --format 'server={{.ServerVersion}}'
```

Create the destination and copy the existing Windows lab. Replace `VM_HOST`
and `VM_USER` with the authorized VM identity:

```powershell
$lab = 'D:\CodeTwin-ML\.lab\vul4py'
# Transfer only the pinned benchmark checkout, prepared workspaces, catalog,
# and summary. Do not copy .git credentials, .env files, production data,
# caches, Docker state, or an additional archive.
tar --exclude='vul4py/workspaces/.vul4py_tools' `
  --exclude='vul4py/runs' -czf D:\CodeTwin-ML\.lab\vul4py-prepared.tar.gz `
  -C D:\CodeTwin-ML\.lab vul4py
scp D:\CodeTwin-ML\.lab\vul4py-prepared.tar.gz VM_USER@VM_HOST:/srv/codetwin-lab/
scp -r D:\CodeTwin-ML\research VM_USER@VM_HOST:/srv/codetwin-lab/CodeTwin-ML/
```

On Ubuntu, unpack without changing file contents, then verify the pinned
benchmark and all 100 preparation outcomes:

```bash
sudo mkdir -p /srv/codetwin-lab
sudo tar -xzf /srv/codetwin-lab/vul4py-prepared.tar.gz -C /srv/codetwin-lab
sudo chown -R "$USER":"$USER" /srv/codetwin-lab
cd /srv/codetwin-lab/vul4py
git rev-parse HEAD
test "$(git rev-parse HEAD)" = f80f861012cb7b7cfeca7323be51d33e72eaf8
grep -c $'\tOK\t' workspaces/prepare_summary.tsv
grep -c $'\tERROR\t' workspaces/prepare_summary.tsv
```

Run the resumable pipeline from the CodeTwin checkout:

```bash
cd /srv/codetwin-lab/CodeTwin-ML
chmod +x research/scripts/linux_lab_resume.sh
LAB_ROOT=/srv/codetwin-lab JOBS=1 research/scripts/linux_lab_resume.sh
```

The script refuses a wrong upstream commit, missing Docker, malformed
preparation summary, non-regular files, or invalid source revision metadata.
It verifies tracked symlinks and reports their case IDs; it never rewrites
legitimate upstream symlinks. Such cases may be excluded by the strict oracle
admission gate, with the exclusion recorded explicitly. It retains
`CVE-2024-47164` and `CVE-2024-4941` as the recorded
checkout failures and never substitutes their revisions.

After admission, calibration still requires a reviewed digest-pinned oracle
image and independent assessor custody. Do not continue to P0/RQ experiments
until those requirements are supplied and the script has produced authentic
scan/JUnit evidence.
