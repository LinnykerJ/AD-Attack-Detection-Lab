<div align="center">

# 🛡️ Purple Team Lab: Ataque e Defesa no Active Directory com Wazuh SIEM

**Simulação de vetores reais de comprometimento de identidade, detecção em tempo real via SIEM/Sysmon e remediação via GPO.**

<p>
  <code>Wazuh </code> &nbsp;•&nbsp;
  <code>Active Directory</code> &nbsp;•&nbsp;
  <code>MITRE ATT&CK</code> &nbsp;•&nbsp;
  <code>Kali Linux</code> &nbsp;•&nbsp;
  <code>Sysmon</code>
</p>

</div>

<p align="center">
  <sub><b>Aviso Ético:</b> Projeto desenvolvido exclusivamente para fins educacionais e pesquisa em segurança defensiva/ofensiva em ambiente isolado. Não utilize estas técnicas em redes sem autorização explícita.</sub>
</p>

---

## 📊 Resumo Executivo (Matriz Purple Team)

Cada cenário deste laboratório executa o ciclo completo de engenharia de detecção: **Exploração → Triagem Forense no SIEM → Hardening → Validação de Bloqueio**.

| Cenário de Ataque | Técnica MITRE | Ferramenta Red Team | Telemetria & Detecção (Blue Team) | Defesa Aplicada (Hardening) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Força Bruta SMB** | `T1110` *(Brute Force)* | `NetExec` | Correlação de falhas de logon (`Event ID 4625`) e bloqueio (`4740`) | **Account Lockout Policy** via GPO (bloqueio após 3 tentativas) |
| **2. Kerberoasting** | `T1558.003` *(Kerberoasting)* | `Impacket GetUserSPNs` | Requisição atípica de TGS com criptografia fraca (`Event ID 4769` / `0x17`) | Desativação de **RC4/DES** via GPO, forçando **AES256 (`0x12`)** |
| **3. DCSync / Dump Remoto** | `T1003.006` *(DCSync)* | `Impacket Secretsdump` | Ativação remota do `RemoteRegistry` e replicação DRSUAPI | Inclusão de contas privilegiadas no grupo **Protected Users** |

---

## 🏗️ Arquitetura e Topologia do Ambiente

O laboratório foi estruturado em uma sub-rede isolada (`NatNetwork — 10.0.2.0/24`) no **Oracle VM VirtualBox**, garantindo visibilidade total entre o atacante, o controlador de domínio e o servidor de monitoramento.

| Host / Função | Sistema Operacional | Endereço IP | Componentes e Serviços Ativos |
| :--- | :--- | :--- | :--- |
| **DC01** *(Alvo Corporativo)* | Windows Server 2022 | `10.0.2.15` | AD DS (`corp.local`), DNS, GPO, Sysmon e Agente Wazuh 5.0.0 |
| **Wazuh Server** *(SIEM / XDR)* | Wazuh OVA (Amazon Linux) | `10.0.2.4` | Wazuh Manager, Indexer, Dashboard e regras MITRE ATT&CK |
| **Kali Linux** *(Estação Atacante)* | Kali Linux Rolling | `10.0.2.5` | `NetExec (nxc)`, `Impacket Suite` e wordlists customizadas |

<details>
  <summary>⚙️ <b>Pré-requisitos de Auditoria e Telemetria</b></summary>
  <br>
  <ul>
    <li>Sub-rede isolada configurada com comunicação bidirecional entre os três nós.</li>
    <li>Políticas de auditoria avançada (<i>Account Logon</i> e <i>Logon/Logoff</i>) habilitadas via GPO no <code>DC01</code>.</li>
    <li>Coleta de eventos de processo e rede via <b>Microsoft Sysmon</b> integrada ao agente do <b>Wazuh 5.0.0</b>.</li>
  </ul>
</details>

---

## Passo 1: Provisionamento do Domínio e Telemetria

Configuração do **Active Directory Domain Services (AD DS)** criando o domínio `corp.local` no servidor `DC01`, seguida da estruturação da Unidade Organizacional (`Empresa`), do usuário padrão (`joao`) e da conta de serviço (`linnyker`) vinculada a um SPN (`MSSQLSvc/DC01.corp.local:1433`).

<p align="center">
  <img src="images/02-ad-users-spn-setup.png" alt="Usuários e SPN" width="80%" />
</p>

<p align="center">
  <img src="images/01-ad-domain-controller-setup.png" alt="Provisionamento AD" width="80%" />
</p>

Em seguida, o **Sysmon** e o **Agente Wazuh 5.0.0** foram instalados no `DC01` para coleta de telemetria em tempo real.

<p align="center">
  <img src="images/03-wazuh-agent-connected.png" alt="Agente Wazuh Conectado" width="80%" />
</p>

---

## Passo 2: Cenário 1 — Força Bruta SMB (Ataque e Bloqueio)

Na estação atacante (Kali Linux), foi disparado um ataque automatizado de força bruta contra o usuário `joao` utilizando `NetExec`:

```bash
nxc smb 10.0.2.15 -u joao -p senhas.txt
```

<p align="center">
  <img src="images/04-cenario1-ataque-bruteforce-kali.png" alt="Ataque Brute Force Kali" width="80%" />
</p>

No painel do **Wazuh SIEM**, os eventos de falha de autenticação (`Event ID 4625`) foram correlacionados, identificando o IP atacante (`10.0.2.5`), a conta alvo (`joao`) e mapeando automaticamente a técnica **MITRE ATT&CK T1110**.

<p align="center">
  <img src="images/05-cenario1-alerta-wazuh.png" alt="Alerta Brute Force Wazuh" width="80%" />
</p>

<details>
  <summary>🔍 <b>Ver detalhes forenses (IOCs e Mapeamento MITRE ATT&CK)</b></summary>
  <br>
  <div align="center">
    <table width="80%">
      <tr>
        <td width="50%" align="center" valign="middle">
          <img src="images/07b-cenario1-iocs-ip-usuario.png" alt="Triagem IOCs Wazuh" width="100%" />
        </td>
        <td width="50%" align="center" valign="middle">
          <img src="images/07c-cenario1-mitre-mapping.png" alt="Mapeamento MITRE Wazuh" width="100%" />
        </td>
      </tr>
    </table>
  </div>
</details>

### 🛡️ Defesa Aplicada (GPO Account Lockout)

Para mitigar o ataque, foi configurada a política **Account Lockout Policy** na *Default Domain Policy*, bloqueando automaticamente qualquer conta após **3 tentativas inválidas**. Ao repetir o ataque, o acesso foi barrado (`STATUS_ACCOUNT_LOCKED_OUT`) mesmo quando a lista alcançou a senha válida.

<p align="center">
  <img src="images/06-cenario1-ataque-bloqueado-kali.png" alt="Ataque Bloqueado Kali" width="80%" />
</p>

<p align="center">
  <img src="images/07-cenario1-alerta-lockout-wazuh.png" alt="Alerta Lockout Wazuh" width="80%" />
</p>

---

## Passo 3: Cenário 2 — Kerberoasting (Extração de TGS e Hardening)

Utilizando o `impacket-GetUserSPNs`, foi enumerada a conta de serviço `linnyker` e requisitado um ticket de serviço (TGS), obtendo o hash criptografado com algoritmo legado **RC4 (`$krb5tgs$23$`)**, suscetível à quebra offline:

```bash
impacket-GetUserSPNs corp.local/Administrator:'<SENHA>' -dc-ip 10.0.2.15 -request
```

<p align="center">
  <img src="images/08-cenario2-kerberoasting-kali.png" alt="Kerberoasting Kali" width="80%" />
</p>

O **Wazuh SIEM** registrou a solicitação atípica do ticket Kerberos (`Event ID 4769`) direcionada ao serviço `Linnyker` a partir do IP `10.0.2.5`.

<p align="center">
  <img src="images/09-cenario2-kerberoasting-alerta-wazuh.png" alt="Alerta Kerberoasting Wazuh" width="80%" />
</p>

<details>
  <summary>🔍 <b>Ver detalhes forenses (Event ID 4769 e SPN alvo)</b></summary>
  <br>
  <p align="center">
    <img src="images/09b-cenario2-kerberoasting-detalhes.png" alt="Detalhes Forenses Kerberoasting" width="60%" />
  </p>
</details>

### 🛡️ Defesa Aplicada (Desativação de RC4 / AES256)

Via **GPO** (*Network security: Configure encryption types allowed for Kerberos*), foram desabilitadas as criptografias legadas **DES** e **RC4_HMAC_MD5**, forçando exclusivamente **AES128 / AES256**. Na nova tentativa de extração, o controlador de domínio emitiu apenas tickets protegidos por **AES256 (`$krb5tgs$18$` / `0x12`)**, confirmado tanto no Kali quanto nos logs do Wazuh.

<p align="center">
  <img src="images/10-cenario2-defesa-aes256-kali.png" alt="Defesa AES256 Kali" width="80%" />
</p>

<details>
  <summary>🔍 <b>Ver detalhes forenses (Validação da criptografia AES256 / 0x12 no Wazuh)</b></summary>
  <br>
  <p align="center">
    <img src="images/10b-cenario2-defesa-aes256-wazuh.png" alt="Defesa AES256 Wazuh" width="60%" />
  </p>
</details>

---

## Passo 4: Cenário 3 — Dump de Credenciais Remoto / DCSync

Por fim, foi simulada a extração remota das bases de credenciais locais (**SAM**) e do banco de dados completo do domínio (**NTDS.dit**) via replicação DRSUAPI (**DCSync**):

```bash
impacket-secretsdump corp.local/Administrator:'<SENHA>'@10.0.2.15
```

<p align="center">
  <img src="images/11-cenario3-secretsdump-dcsync-kali.png" alt="SecretsDump Kali" width="80%" />
</p>

O **Wazuh SIEM** capturou a ativação remota do serviço `RemoteRegistry` e as requisições anômalas de tickets envolvendo `DC01$` e `Administrator` durante o dump.

<p align="center">
  <img src="images/12-cenario3-dcsync-alerta-wazuh.png" alt="Alerta DCSync Wazuh" width="80%" />
</p>

### 🛡️ Defesa Aplicada (Grupo Protected Users)

Como mitigação, a conta privilegiada `Administrator` foi inserida no grupo nativo **Protected Users** do Active Directory, bloqueando autenticação legada NTLM pela rede e delegação irrestrita. Ao repetir a tentativa de dump remoto via NTLM, a conexão foi recusada pelo controlador de domínio e registrada no SIEM.

<p align="center">
  <img src="images/13-cenario3-defesa-protected-users.png" alt="Grupo Protected Users" width="80%" />
</p>

<details>
  <summary>🔍 <b>Ver evidência de bloqueio no Wazuh SIEM (Protected Users)</b></summary>
  <br>
  <p align="center">
    <img src="images/13b-cenario3-bloqueio-protected-users-wazuh.png" alt="Bloqueio Protected Users Wazuh" width="80%" />
  </p>
</details>

---

<div align="center">

⚡ *"Onde o código encontra o comportamento humano, a engenharia mais complexa de segurança ainda se resolve na psicologia de um único clique."*

</div>
