# 🛡️ Lab Purple Team: Ataque e Defesa no Active Directory com Wazuh SIEM

Laboratório prático que demonstra como ataques reais contra um ambiente corporativo Microsoft Active Directory são executados, detectados em tempo real por um SIEM (Wazuh) e mitigados através de políticas de segurança (GPO).

---

## ⚠️ Aviso Ético e Legal

Este projeto foi desenvolvido para fins estritamente educacionais e de estudo em cibersegurança defensiva e ofensiva. O objetivo é compreender o funcionamento de vetores de ataque em ambientes Windows para estruturar regras de monitoramento e defesas eficazes.

Não utilize as técnicas ou ferramentas aqui documentadas em sistemas ou redes sem autorização explícita. O autor não se responsabiliza pelo mau uso das informações aqui contidas.

---

## 📝 Sobre o Projeto

Este repositório documenta a construção e os testes de segurança de um ambiente corporativo simulado (**Purple Team**). O cenário envolve um controlador de domínio Windows Server (`corp.local`) monitorado via **Wazuh SIEM 5.0.0** e **Sysmon**, submetido a três vetores clássicos de comprometimento de identidade disparados a partir de uma estação **Kali Linux**:

1. **Força Bruta SMB (`MITRE ATT&CK T1110`)**
2. **Kerberoasting (`MITRE ATT&CK T1558.003`)**
3. **Dump de Credenciais Remoto / DCSync (`MITRE ATT&CK T1003.006`)**

Para cada cenário, o fluxo segue o ciclo completo: **Exploração -> Detecção e Triagem no SIEM -> Aplicação de Defesa (Hardening) -> Validação do Bloqueio**.

---

## 🛠️ Tecnologias Utilizadas

* **SIEM & XDR:** Wazuh 5.0.0 (Manager, Indexer & Dashboard)
* **Telemetria de Endpoint:** Microsoft Sysmon e Windows Advanced Audit Policy
* **Ambiente do Alvo:** Windows Server 2022 (Active Directory, DNS, GPO) — IP: `10.0.2.15`
* **Ambiente do Atacante:** Kali Linux (`NetExec`, `Impacket`) — IP: `10.0.2.5`
* **Servidor de Monitoramento:** Wazuh OVA Linux — IP: `10.0.2.4`
* **Virtualização:** Oracle VM VirtualBox

### Pré-requisitos

* Três máquinas virtuais configuradas na mesma sub-rede isolada (`NatNetwork - 10.0.2.0/24`) com visibilidade entre si.
* Políticas de auditoria avançada (*Account Logon* e *Logon/Logoff*) habilitadas no controlador de domínio.
* Agente do Wazuh e Sysmon ativos no Windows Server enviando eventos para o servidor SIEM.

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

![Agente Wazuh Conectado](images/03-wazuh-agent-connected.png)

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



### Defesa Aplicada (GPO Account Lockout)

Para mitigar o ataque, foi configurada a política **Account Lockout Policy** na *Default Domain Policy*, bloqueando automaticamente qualquer conta após **3 tentativas inválidas**. Ao repetir o ataque, o acesso foi barrado (`STATUS_ACCOUNT_LOCKED_OUT`) mesmo quando a lista alcançou a senha válida.

![Ataque Bloqueado Kali](images/06-cenario1-ataque-bloqueado-kali.png)

![Alerta Lockout Wazuh](images/07-cenario1-alerta-lockout-wazuh.png)

---

## Passo 3: Cenário 2 — Kerberoasting (Extração de TGS e Hardening)

Utilizando o `impacket-GetUserSPNs`, foi enumerada a conta de serviço `linnyker` e requisitado um ticket de serviço (TGS), obtendo o hash criptografado com algoritmo legado **RC4 (`$krb5tgs$23$`)**, suscetível à quebra offline:

```bash
impacket-GetUserSPNs corp.local/Administrator:'<SENHA>' -dc-ip 10.0.2.15 -request
```

![Kerberoasting Kali](images/08-cenario2-kerberoasting-kali.png)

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


### Defesa Aplicada (Desativação de RC4 / AES256)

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

![SecretsDump Kali](images/11-cenario3-secretsdump-dcsync-kali.png)

O **Wazuh SIEM** capturou a ativação remota do serviço `RemoteRegistry` e as requisições anômalas de tickets envolvendo `DC01$` e `Administrator` durante o dump.

![Alerta DCSync Wazuh](images/12-cenario3-dcsync-alerta-wazuh.png)

### Defesa Aplicada (Grupo Protected Users)

Como mitigação, a conta privilegiada `Administrator` foi inserida no grupo nativo **Protected Users** do Active Directory, bloqueando autenticação legada NTLM pela rede e delegação irrestrita. Ao repetir a tentativa de dump remoto via NTLM, a conexão foi recusada pelo controlador de domínio e registrada no SIEM.

![Grupo Protected Users](images/13-cenario3-defesa-protected-users.png)

![Bloqueio Protected Users Wazuh](images/13b-cenario3-bloqueio-protected-users-wazuh.png)

---

⚡ *"Onde o código encontra o comportamento humano, a engenharia mais complexa de segurança ainda se resolve na psicologia de um único clique."*
