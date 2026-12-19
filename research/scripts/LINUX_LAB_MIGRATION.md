# Linux lab migration and resume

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
tar -czf D:\CodeTwin-ML\.lab\vul4py-prepared.tar.gz -C D:\CodeTwin-ML\.lab vul4py
scp D:\CodeTwin-ML\.lab\vul4py-prepared.tar.gz VM_USER@VM_HOST:/srv/codetwin-lab/
scp -r D:\CodeTwin-ML VM_USER@VM_HOST:/srv/codetwin-lab/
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
preparation summary, symlinks, non-regular files, or invalid source revision
metadata. It retains `CVE-2024-47164` and `CVE-2024-4941` as the recorded
checkout failures and never substitutes their revisions.

After admission, calibration still requires a reviewed digest-pinned oracle
image and independent assessor custody. Do not continue to P0/RQ experiments
until those requirements are supplied and the script has produced authentic
scan/JUnit evidence.
