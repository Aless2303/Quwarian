# Quwarian — Ansible Deployment

Automated deployment for the Quwarian cryptographic-posture scanner.

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| **Ansible ≥ 2.14** | `pip install ansible` |
| **Collections** | `ansible.posix`, `community.postgresql`, `community.rabbitmq` |
| **SSH key** | Path configured in `ansible.cfg` → `private_key_file` |
| **Network** | Laptop can reach all 3 VMs on their floating IPs |

Install collections:

```bash
ansible-galaxy collection install ansible.posix community.postgresql community.rabbitmq
```

## Directory layout

```
ansible/
├── ansible.cfg                 # Ansible configuration
├── inventory.yml               # Host inventory (master + workers)
├── group_vars/
│   └── all.yml                 # Shared variables (DB, RabbitMQ, routes, …)
├── playbooks/
│   ├── setup.yml               # Full first-time setup (infra + code + Celery)
│   ├── deploy.yml              # Quick re-deploy (code sync + restart Celery)
│   └── teardown.yml            # Stop services / full cleanup
└── roles/
    ├── master/                 # PostgreSQL, RabbitMQ, Redis install & config
    ├── worker/                 # Worker packages + connectivity checks
    ├── common/                 # Code sync (rsync), venv, pip, .env
    ├── celery/                 # Celery systemd service + env files
    └── routes/                 # Cross-subnet routes + ICMP redirect disable
```

## Usage

All commands run from the `ansible/` directory:

```bash
cd ansible/
```

### 1. First-time setup

Installs everything (PostgreSQL, RabbitMQ, Redis, Python venv, Celery
systemd services, cross-subnet routes):

```bash
ansible-playbook playbooks/setup.yml
```

### 2. Quick re-deploy (after code changes)

Syncs code via rsync, recreates venv if needed, restarts Celery:

```bash
ansible-playbook playbooks/deploy.yml
```

### 3. Run a scan

SSH into master and launch the interactive CLI:

```bash
ssh -i /path/to/key ubuntu@<MASTER_FLOATING_IP>
cd ~/NEW_LICENTA
source .venv/bin/activate
python quwarian.py
```

### 4. Teardown

Stop Celery workers (keeps everything else):

```bash
ansible-playbook playbooks/teardown.yml
```

Full cleanup (removes project dirs, DB, RabbitMQ user):

```bash
ansible-playbook playbooks/teardown.yml -e full_clean=true
```

## Customization

All tuneable values live in `group_vars/all.yml`:

- **Database** credentials (`db_user`, `db_pass`, `db_name`)
- **RabbitMQ** credentials (`rabbitmq_user`, `rabbitmq_pass`)
- **System packages** per role (`master_packages`, `worker_packages`)
- **Cross-subnet routes** (`cross_subnet_routes`)
- **Project paths** (`project_dir`, `local_project_dir`)

## Inventory

Edit `inventory.yml` to change VM addresses:

```yaml
all:
  children:
    master:
      hosts:
        buc-pc-scan:
          ansible_host: 10.102.11.34      # floating IP
          internal_ip:  10.0.10.242        # internal IP
    workers:
      hosts:
        buc-pc-mgmt:
          ansible_host: 10.102.12.48
          internal_ip:  10.0.10.178
        buc-pc-worker:
          ansible_host: 10.102.11.240
          internal_ip:  10.0.10.160
```

## Troubleshooting

```bash
# Test connectivity
ansible all -m ping

# Run with verbose output
ansible-playbook playbooks/setup.yml -vv

# Run only a specific tag
ansible-playbook playbooks/setup.yml --tags routes
```
