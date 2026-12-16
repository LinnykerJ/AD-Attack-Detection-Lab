# 🛡️ Active Directory Defense & Attack Lab with Wazuh SIEM & Sysmon

![Wazuh](https://shields.io)
![Windows Server](https://shields.io)
![Kali Linux](https://shields.io)
![MITRE ATT&CK](https://shields.io)

Laboratório prático de **Purple Team (Blue Team + Red Team)** focado na construção, monitoramento, detecção e endurecimento (*hardening*) de um ambiente corporativo **Microsoft Active Directory** utilizando **Wazuh SIEM 5.0.0** e **Sysmon**.

O objetivo do projeto é simular ataques reais contra identidades de domínio a partir de uma máquina **Kali Linux**, realizar a triagem forense e correlação de eventos no **Wazuh** mapeados ao **MITRE ATT&CK**, aplicar políticas de mitigação via **GPO (Group Policy Objects)** e validar o bloqueio das ameaças.

---

## 🏗️ Arquitetura do Laboratório

Todas as máquinas virtuais operam em uma sub-rede isolada (`NatNetwork - 10.0.2.0/24`) no Oracle VirtualBox:

| Máquina Virtual | Sistema Operacional | IP | Papel no Ambiente |
| :--- | :--- | :--- | :--- |
| **`DC01`** | Windows Server 2022 | `10.0.2.15` | Domain Controller (`corp.local`), DNS, Agente Wazuh + Sysmon |
| **`Wazuh Server`** | Linux (OVA Oficial) | `10.0.2.4` | Wazuh Manager, Indexer & Dashboard (`5.0.0`) |
| **`Attacker`** | Kali Linux | `10.0.2.5` | Estação ofensiva (`NetExec`, `Impacket`) |

---

## ⚙️ 1. Provisionamento e Telemetria (Setup)

### 1.1. Promoção do Domain Controller (`corp.local`)
Configuração do Active Directory Domain Services (AD DS) e DNS integrado no `DC01`.

![AD Setup](assets/01-ad-domain-controller-setup.png)

### 1.2. Estrutura Organizacional e Conta de Serviço (SPN)
Criação da Unidade Organizacional (`Empresa`), do usuário padrão (`joao`) e da conta de serviço (`linnyker`) associada a um Service Principal Name (`MSSQLSvc/DC01.corp.local:1433`).

![AD Users e SPN](assets/02-ad-users-spn-setup.png)

### 1.3. Integração com Wazuh SIEM 5.0.0 e Sysmon
Ativação das Políticas de Auditoria Avançada (*Kerberos Authentication Service*, *Kerberos Service Ticket Operations* e *Audit Logon*), instalação do **Sysmon** e conexão do **Agente Wazuh** no `DC01`.

![Wazuh Agent Connected](assets/03-wazuh-agent-connected.png)

---

## ⚔️ 2. Cenários de Ataque, Detecção e Mitigação

### 🔴 Cenário 1: Força Bruta SMB (`MITRE ATT&CK T1110`)

* **Vetor de Ataque:** Tentativas automatizadas de autenticação SMB contra a conta `corp.local\joao` utilizando `NetExec (nxc)`.
* **Execução:**
  ```bash
  nxc smb 10.0.2.15 -u joao -p senhas.txt
  ```

![Ataque Brute Force Kali](assets/04-cenario1-ataque-bruteforce-kali.png)

* **Detecção e Triagem no Wazuh SIEM:** O Wazuh ingeriu os eventos `Event ID 4625` (*Logon Failure*), identificando o IP de origem (`10.0.2.5`), o usuário alvo (`joao`) e mapeando automaticamente a técnica `T1110 (Brute Force)`.

![Alerta Brute Force Wazuh](assets/05-cenario1-alerta-wazuh.png)
![IOCs IP e Usuario](assets/07b-cenario1-iocs-ip-usuario.png)
![MITRE Mapping](assets/07c-cenario1-mitre-mapping.png)

* **Mitigação Aplicada (Blue Team):** Configuração da política **Account Lockout Policy** na *Default Domain Policy* via GPO definindo o bloqueio automático da conta após **3 tentativas inválidas** (`Account lockout threshold = 3`).
* **Validação da Defesa:** Ao repetir o ataque, a conta foi bloqueada na 4ª tentativa (`STATUS_ACCOUNT_LOCKED_OUT`), impedindo o acesso mesmo quando a wordlist alcançou a senha válida.

![Ataque Bloqueado Kali](assets/06-cenario1-ataque-bloqueado-kali.png)
![Alerta Lockout Wazuh](assets/07-cenario1-alerta-lockout-wazuh.png)

---

### 🟠 Cenário 2: Kerberoasting (`MITRE ATT&CK T1558.003`)

* **Vetor de Ataque:** Enumeração de contas com SPN ativo e solicitação de Ticket Granting Service (TGS) para extração de hash criptografado com algoritmo legado **RC4 (`0x17` / `$krb5tgs$23$`)**, passível de quebra offline.
* **Execução:**
  ```bash
  impacket-GetUserSPNs corp.local/Administrator:'<SENHA>' -dc-ip 10.0.2.15 -request
  ```

![Kerberoasting Kali](assets/08-cenario2-kerberoasting-kali.png)

* **Detecção e Triagem no Wazuh SIEM:** Correlação do evento `Event ID 4769` (*A Kerberos service ticket was requested*) direcionado ao serviço `Linnyker` a partir do IP `10.0.2.5`.

![Alerta Kerberoasting Wazuh](assets/09-cenario2-kerberoasting-alerta-wazuh.png)
![Detalhes Kerberoasting Wazuh](assets/09b-cenario2-kerberoasting-detalhes.png)

* **Mitigação Aplicada (Blue Team):** Hardening via GPO em *Network security: Configure encryption types allowed for Kerberos*, desabilitando completamente **DES** e **RC4_HMAC_MD5**, forçando exclusivamente **AES128 / AES256**, além de habilitar o suporte AES na conta de serviço `linnyker`.
* **Validação da Defesa:** Nova requisição de TGS comprovou a emissão exclusiva de tickets protegidos por **AES256 (`$krb5tgs$18$` / `0x12` - `AES256-CTS-HMAC-SHA1-96`)** tanto no Kali quanto nos logs forenses do Wazuh.

![Defesa AES256 Kali](assets/10-cenario2-defesa-aes256-kali.png)
![Defesa AES256 Wazuh](assets/10b-cenario2-defesa-aes256-wazuh.png)

---

### 🟣 Cenário 3: Dump de Credenciais Remoto / DCSync (`MITRE ATT&CK T1003.006`)

* **Vetor de Ataque:** Extração remota das bases locais (SAM / LSA Secrets) e replicação de diretório via protocolo DRSUAPI (**DCSync**) para obtenção dos hashes NTLM de todo o domínio (`NTDS.dit`), incluindo `krbtgt`.
* **Execução:**
  ```bash
  impacket-secretsdump corp.local/Administrator:'<SENHA>'@10.0.2.15
  ```

![SecretsDump Kali](assets/11-cenario3-secretsdump-dcsync-kali.png)

* **Detecção e Triagem no Wazuh SIEM:** Identificação de atividade atípica de início de serviços remotos (`RemoteRegistry`) e solicitações anômalas de tickets Kerberos envolvendo a conta de máquina `DC01$` e `Administrator`.

![Alerta DCSync Wazuh](assets/12-cenario3-dcsync-alerta-wazuh.png)

* **Mitigação Aplicada (Blue Team):** Inclusão das contas de alto privilégio no grupo de segurança nativo **Protected Users** do Active Directory, bloqueando autenticação legada NTLM pela rede, delegação irrestrita e armazenamento em cache de credenciais.
* **Validação da Defesa:** Nova tentativa de execução remota via NTLM foi bloqueada pelo Domain Controller e registrada pelo Wazuh como falha de restrição de conta.

![Protected Users Setup](assets/13-cenario3-defesa-protected-users.png)
![Bloqueio Protected Users Wazuh](assets/13b-cenario3-bloqueio-protected-users-wazuh.png)

---

## 🛠️ Tecnologias & Ferramentas Utilizadas

* **SIEM & XDR:** Wazuh 5.0.0 (Manager, Indexer, Dashboard)
* **Endpoint Telemetry:** Microsoft Sysmon, Windows Advanced Audit Policy
* **Infraestrutura & Identidade:** Windows Server 2022, Active Directory (AD DS), DNS, Group Policy (GPO)
* **Ferramentas Ofensivas:** Kali Linux, NetExec (`nxc`), Impacket (`GetUserSPNs`, `secretsdump`)
* **Virtualização:** Oracle VM VirtualBox

---

> ⚡ *"Onde o código encontra o comportamento humano, a engenharia mais complexa de segurança ainda se resolve na psicologia de um único clique."*
