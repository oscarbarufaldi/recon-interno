# Análise de Vulnerabilidades Interna

Plataforma web para varredura de vulnerabilidades em **redes internas** (IP/CIDR), com dashboards, ciclo de vida e análise **Active Directory / SMB / LDAP**.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-3.0+-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Funcionalidades

- Varredura por **Escopo da Rede** (CIDR / IPs)
- Descoberta de hosts, portas, CVEs e evidências
- Integração: **nmap**, **naabu**, **nuclei**, **nikto**, **NVD**
- **AD/SMB/LDAP**: netexec, enum4linux, smbmap, ldapsearch
- **Domain Controller**: BloodHound + Certipy (ESC1–ESC16)
- Dashboards: Consulta, Consolidada, Mapa mental, Ciclo de vida
- Persistência completa em **SQLite** para histórico e comparativos

## Instalação rápida

```bash
git clone https://github.com/SEU_USUARIO/analise-vuln-interna.git
cd analise-vuln-interna
chmod +x install.sh installer/*.sh start.sh
sudo ./install.sh full
./start.sh
```

Acesse: **http://localhost:5020**

Documentação completa: [INSTALL.md](INSTALL.md)

## Atualização de ferramentas

```bash
./installer/update-tools.sh
```

## Uso

1. Crie um **Escopo da Rede** (ex: `Rede Matriz`)
2. Informe as redes: `10.0.0.0/24`, `192.168.1.0/24`
3. Selecione os módulos e inicie a varredura
4. Consulte resultados em **Consulta de Análises** ou **Ciclo de vida**

O progresso persiste ao sair e voltar ao Painel de Execução.

## Páginas

| Rota | Descrição |
|------|-----------|
| `/` | Painel de Execução |
| `/consulta` | Consulta de Análises |
| `/consulta-consolidada` | Análise consolidada por IP |
| `/mapa-mental` | Mapa mental (IP / CVE / ativo) |
| `/ciclo-vida` | Comparativo entre scans |

## API

| Método | Endpoint | Descrição |
|--------|----------|-----------|
| POST | `/api/scans` | Iniciar varredura |
| GET | `/api/scans/active` | Scan em execução |
| GET | `/api/snapshot/latest?campaign=X` | Último snapshot |
| GET | `/api/ciclo-vida/compare` | Comparar dois scans |

## Estrutura do projeto

```
├── app.py
├── database.py
├── lifecycle_service.py
├── scanner/          # discovery, portscan, vulnscan, adscan, dc_advanced
├── services/         # snapshot builder
├── templates/
├── static/
├── installer/        # scripts de instalação e atualização
├── data/             # SQLite (local, não versionado)
└── scans/            # artefatos (local, não versionado)
```

## Variáveis de ambiente

```bash
cp .env.example .env
```

| Variável | Padrão | Descrição |
|----------|--------|-----------|
| `FLASK_RUN_HOST` | `0.0.0.0` | Host do servidor |
| `FLASK_RUN_PORT` | `5020` | Porta |
| `FLASK_SECRET_KEY` | — | Chave de sessão Flask |
| `NVD_API_KEY` | — | API NVD (opcional) |

## Aviso legal

Utilize **apenas em redes internas autorizadas**. Varreduras não autorizadas podem violar políticas de segurança e legislação aplicável.

## Licença

[MIT](LICENSE)
