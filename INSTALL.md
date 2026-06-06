# Guia de instalação

Plataforma de varredura de vulnerabilidades em redes internas (IP/CIDR).

## Requisitos

| Item | Versão mínima |
|------|----------------|
| SO | Debian 12+, Ubuntu 22.04+, **Kali Linux** (recomendado) |
| Python | 3.10+ |
| RAM | 4 GB (8 GB+ para redes grandes) |
| Permissões | `sudo` para instalar pacotes do sistema |

### Ferramentas de varredura (instaladas pelo script)

**Obrigatórias:** `nmap`  
**Recomendadas:** `naabu`, `nuclei`, `nikto`, `httpx`, `masscan`  
**AD/SMB:** `netexec`, `enum4linux`, `smbmap`, `ldapsearch`  
**DC avançado:** `bloodhound-python`, `certipy-ad`

## Instalação rápida (Kali / Debian)

```bash
git clone https://github.com/SEU_USUARIO/analise-vuln-interna.git
cd analise-vuln-interna
chmod +x install.sh installer/*.sh start.sh
sudo ./install.sh full
./start.sh
```

Acesse: **http://localhost:5020**

## Perfis de instalação

| Comando | Descrição |
|---------|-----------|
| `sudo ./install.sh full` | Pacotes apt + Go tools + Nuclei templates + BloodHound + Certipy |
| `./install.sh app` | Apenas Python venv (ferramentas já no sistema) |

## Pós-instalação

```bash
# Atualizar nuclei, templates e dependências Python
./installer/update-tools.sh

# Variáveis de ambiente (opcional)
cp .env.example .env

# Serviço systemd (opcional)
WITH_SERVICE=true sudo ./install.sh full
sudo systemctl status vuln-interna
```

## Estrutura após instalação

```
analise-vuln-interna/
├── app.py                 # Aplicação Flask
├── database.py            # SQLite
├── install.sh             # Atalho do instalador
├── start.sh               # Iniciar servidor
├── installer/
│   ├── install.sh         # Instalador principal
│   ├── install-dependencies.sh
│   ├── update-tools.sh
│   └── install-service.sh
├── scanner/               # Motor de varredura
├── services/              # Snapshots e consultas
├── templates/             # Interface web
├── static/                # CSS/JS
├── data/                  # Banco SQLite (gerado localmente)
└── scans/                 # Artefatos de scan (gerado localmente)
```

## Solução de problemas

### Nuclei não encontrado

```bash
export PATH="$PATH:$HOME/go/bin"
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

### Sem sudo / apt

```bash
./install.sh app
./installer/update-tools.sh
```

### Porta em uso

```bash
FLASK_RUN_PORT=5021 ./start.sh
```

### Permissões nmap

Alguns scans podem exigir root:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
```

## Aviso legal

Utilize **apenas em redes internas autorizadas** pela organização.
