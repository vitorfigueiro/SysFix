from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import base64
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from config import get_data_dir, get_storage_backend
from security import SecurityValidator

_SEC_OPS_LOCK = threading.RLock()
_VALID_COLLECTIONS = {
    "automacao_ativos",
    "cyber_auditorias",
    "cyber_achados",
    "cyber_checklists",
    "cyber_kb",
    "cyber_automacoes",
    "cyber_pesquisas_google",
    "cyber_google_config",
}

AUTOMACAO_PILARES = {
    "cameras": "Câmeras & CFTV",
    "infraestrutura": "Infraestrutura & Racks",
    "iot": "Aparelhos IoT & Sensores",
    "alarmes": "Alarmes & Controle de Acesso",
}

AUTOMACAO_STATUS = {"Conforme", "Alerta", "Crítico"}

CYBER_SEVERIDADES = ("Crítica", "Alta", "Média", "Baixa", "Informativa")
CYBER_ACHADO_STATUS = ("Aberto", "Em Mitigação", "Resolvido", "Risco Aceito")

_PATCHBOT_SLA_POR_SEV: dict[str, tuple[str, float]] = {
    "Crítica": ("24 horas (Emergencial)", 9.1),
    "Alta": ("7 dias", 7.8),
    "Média": ("30 dias", 5.8),
    "Baixa": ("60 dias", 3.5),
    "Informativa": ("90 dias (Melhoria contínua)", 2.0),
}

_PATCHBOT_KB_REGRAS: list[tuple[tuple[str, ...], dict[str, Any]]] = [
    (
        ("hsts", "strict-transport-security"),
        {
            "cve_cwe": "CWE-319 (Cleartext Transmission)",
            "cvss_score": 6.5,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
            "owasp": "OWASP A02:2021 — Cryptographic Failures",
            "cis_control": "CIS v8 3.10 (Encrypt Sensitive Data in Transit)",
            "mitre_attack": "T1557 — Adversary-in-the-Middle (SSL Stripping)",
            "descricao_tecnica": "O servidor não envia o cabeçalho HTTP Strict-Transport-Security (HSTS). Sem HSTS, o navegador permite a primeira conexão em HTTP puro, abrindo brecha para ataques de downgrade (SSL Stripping) em redes Wi-Fi públicas ou comprometidas.",
            "impacto": "Interceptação de cookies de sessão, credenciais ou redirecionamento malicioso de usuários antes da negociação HTTPS.",
            "passos_remediacao": [
                "Garanta que todo o domínio e subdomínios possuam certificado HTTPS válido e redirecionamento 301 de HTTP para HTTPS.",
                "Adicione o header no proxy/servidor web: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
                "Teste inicialmente com max-age=300 e depois suba para 31536000 (1 ano).",
                "Reexecute o Byte-Scanner para confirmar presença do header.",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I strict-transport-security",
        },
    ),
    (
        ("csp", "content-security-policy"),
        {
            "cve_cwe": "CWE-79 (XSS) / CWE-1021",
            "cvss_score": 6.1,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "owasp": "OWASP A03:2021 — Injection / A05:2021 Security Misconfiguration",
            "cis_control": "CIS v8 16.11 (Application Security Hardening)",
            "mitre_attack": "T1059.007 — JavaScript Execution / Magecart",
            "descricao_tecnica": "Ausência do cabeçalho Content-Security-Policy (CSP), responsável por restringir de quais origens o navegador pode carregar scripts, estilos, imagens e frames.",
            "impacto": "Se existir qualquer ponto de injeção XSS ou script de terceiro comprometido, o navegador executará código malicioso sem barreira, permitindo roubo de tokens e alteração da página.",
            "passos_remediacao": [
                "Mapeie os domínios legítimos de scripts, fontes, estilos e APIs usados pelo sistema.",
                "Ative inicialmente em modo monitoramento: Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; frame-ancestors 'self'.",
                "Após validar ausência de bloqueios legítimos, aplique o header Content-Security-Policy em modo enforce.",
                "Evite 'unsafe-inline' e 'unsafe-eval' sempre que possível usando nonces/hashes.",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I content-security-policy",
        },
    ),
    (
        ("x-content-type-options", "nosniff"),
        {
            "cve_cwe": "CWE-16 (Configuration) / CWE-434",
            "cvss_score": 4.3,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "owasp": "OWASP A05:2021 — Security Misconfiguration",
            "cis_control": "CIS v8 4.1 (Secure Configuration Process)",
            "mitre_attack": "T1189 — Drive-by Compromise (MIME Sniffing)",
            "descricao_tecnica": "O cabeçalho X-Content-Type-Options: nosniff não está configurado. Navegadores podem tentar adivinhar (MIME sniffing) o tipo de conteúdo e interpretar arquivos de texto/imagem como scripts executáveis.",
            "impacto": "Facilita ataques de XSS via upload de arquivos ou respostas mal tipadas.",
            "passos_remediacao": [
                "Configure no Nginx: add_header X-Content-Type-Options \"nosniff\" always;",
                "Ou no Apache: Header always set X-Content-Type-Options \"nosniff\"",
                "Valide que arquivos estáticos (.js, .css, .png) sejam servidos com Content-Type correto.",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I x-content-type-options",
        },
    ),
    (
        ("x-frame-options", "clickjacking"),
        {
            "cve_cwe": "CWE-1021 (Improper Restriction of Rendered UI Layers)",
            "cvss_score": 4.7,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
            "owasp": "OWASP A05:2021 — Security Misconfiguration",
            "cis_control": "CIS v8 16.11 (Application Hardening)",
            "mitre_attack": "T1185 — Browser Session Hijacking (Clickjacking)",
            "descricao_tecnica": "Sem X-Frame-Options (ou diretiva CSP frame-ancestors), a aplicação pode ser embutida em um <iframe> invisível dentro de um site malicioso.",
            "impacto": "Usuários autenticados podem ser induzidos a clicar em botões sensíveis (ex.: aprovar acessos, alterar senha ou excluir dados) sem perceber (Clickjacking).",
            "passos_remediacao": [
                "Adicione o header X-Frame-Options: DENY (ou SAMEORIGIN se usar iframes internos).",
                "Em conjunto, adicione frame-ancestors 'none' (ou 'self') na Content-Security-Policy.",
                "Verifique se o login e páginas administrativas não carregam dentro de frames externos.",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I x-frame-options",
        },
    ),
    (
        ("referrer-policy",),
        {
            "cve_cwe": "CWE-200 (Exposure of Sensitive Information)",
            "cvss_score": 3.1,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "owasp": "OWASP A05:2021 — Security Misconfiguration",
            "cis_control": "CIS v8 3.3 (Configure Data Access Control Lists)",
            "mitre_attack": "T1592 — Gather Victim Host Information",
            "descricao_tecnica": "Ausência de Referrer-Policy explícita permite que URLs internas, IDs de chamados ou parâmetros de consulta vazem no cabeçalho Referer ao clicar em links externos.",
            "impacto": "Vazamento acidental de caminhos internos, tokens em URL ou dados operacionais para servidores de terceiros.",
            "passos_remediacao": [
                "Adicione o header: Referrer-Policy: strict-origin-when-cross-origin (ou no-referrer).",
                "Evite trafegar tokens ou dados sensíveis na query string da URL.",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I referrer-policy",
        },
    ),
    (
        ("permissions-policy",),
        {
            "cve_cwe": "CWE-16 (Configuration)",
            "cvss_score": 2.6,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "owasp": "OWASP A05:2021 — Security Misconfiguration",
            "cis_control": "CIS v8 4.1 (Secure Configuration Process)",
            "mitre_attack": "T1123 / T1125 — Audio/Video Capture",
            "descricao_tecnica": "Sem Permissions-Policy, o navegador não restringe explicitamente recursos como câmera, microfone, geolocalização e USB para iframes ou scripts carregados.",
            "impacto": "Aumenta a superfície caso scripts externos ou embeds tentem requisitar APIs sensíveis do navegador.",
            "passos_remediacao": [
                "Adicione o header: Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=().",
                "Libere apenas recursos realmente usados pela aplicação (ex.: camera=(self)).",
            ],
            "comando_validacao": "curl -sI https://SEU_DOMINIO | findstr /I permissions-policy",
        },
    ),
    (
        ("certificado tls", "ssl/tls", "tls/https", "expirado", "expira em"),
        {
            "cve_cwe": "CWE-295 (Improper Certificate Validation)",
            "cvss_score": 8.1,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L",
            "owasp": "OWASP A02:2021 — Cryptographic Failures",
            "cis_control": "CIS v8 3.10 (Encrypt Sensitive Data in Transit)",
            "mitre_attack": "T1557 — Adversary-in-the-Middle",
            "descricao_tecnica": "Certificado SSL/TLS expirado, próximo do vencimento, autoassinado ou com cadeia incompleta na porta 443.",
            "impacto": "Bloqueio de acesso pelos navegadores, perda de confiança, falha em integrações API/webhooks e exposição a ataques Man-in-the-Middle.",
            "passos_remediacao": [
                "Renove o certificado imediatamente via Certbot/ACME (Let's Encrypt) ou sua Autoridade Certificadora.",
                "Verifique se o fullchain (certificado + intermediários) está instalado corretamente no servidor web/proxy.",
                "Desative TLS 1.0 e TLS 1.1; mantenha apenas TLS 1.2 e TLS 1.3 com cifras AEAD.",
                "Configure renovação automática e alerta 30 dias antes do vencimento no Auto-Shield.",
            ],
            "comando_validacao": "openssl s_client -connect SEU_DOMINIO:443 -servername SEU_DOMINIO </dev/null 2>/dev/null | openssl x509 -noout -dates -issuer -subject",
        },
    ),
    (
        ("telnet", "porta 23"),
        {
            "cve_cwe": "CWE-319 (Cleartext Transmission of Sensitive Information)",
            "cvss_score": 9.8,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "owasp": "OWASP A02:2021 — Cryptographic Failures",
            "cis_control": "CIS v8 4.8 (Uninstall or Disable Unnecessary Services)",
            "mitre_attack": "T1021 — Remote Services / T1040 — Network Sniffing",
            "descricao_tecnica": "Serviço Telnet (TCP/23) detectado ativo. Todo o tráfego, incluindo usuário e senha administrativa, trafega em texto plano sem qualquer criptografia.",
            "impacto": "Captura imediata de credenciais na rede local, tomada de controle de switches/roteadores/impressoras e propagação de botnets (ex.: Mirai).",
            "passos_remediacao": [
                "Desabilite imediatamente o serviço Telnet no equipamento (switch, roteador, Linux ou IoT).",
                "Habilite SSHv2 com autenticação por chave pública e desative login root direto.",
                "Crie regra de firewall bloqueando TCP/23 em todas as interfaces.",
                "Troque todas as senhas que já foram digitadas via Telnet.",
            ],
            "comando_validacao": "Test-NetConnection -ComputerName IP_ALVO -Port 23",
        },
    ),
    (
        ("smb", "445"),
        {
            "cve_cwe": "CWE-284 (Improper Access Control)",
            "cvss_score": 8.8,
            "cvss_vetor": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "owasp": "OWASP A01:2021 — Broken Access Control",
            "cis_control": "CIS v8 12.2 (Establish and Maintain a Secure Network Architecture)",
            "mitre_attack": "T1021.002 — SMB/Windows Admin Shares",
            "descricao_tecnica": "Serviço SMB/CIFS (TCP/445) exposto na rede. É o principal vetor de movimentação lateral de ransomware, roubo de arquivos compartilhados e exploração de SMBv1.",
            "impacto": "Criptografia em massa de servidores/estações por ransomware, enumeração de compartilhamentos e comprometimento do domínio.",
            "passos_remediacao": [
                "Desative SMBv1 imediatamente em todos os servidores e estações Windows.",
                "Ative assinatura SMB (SMB Signing) obrigatória via GPO.",
                "Restrinja TCP/445 no firewall apenas às sub-redes internas que realmente precisam acessar arquivos; jamais exponha na WAN.",
                "Revise permissões NTFS e remova compartilhamentos abertos para 'Todos (Everyone)'.",
            ],
            "comando_validacao": "Get-SmbServerConfiguration | Select EnableSMB1Protocol, RequireSecuritySignature, EncryptData",
        },
    ),
    (
        ("rdp", "3389"),
        {
            "cve_cwe": "CWE-284 / CWE-307 (Brute Force)",
            "cvss_score": 8.6,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "owasp": "OWASP A07:2021 — Identification and Authentication Failures",
            "cis_control": "CIS v8 6.4 (Require MFA for Remote Network Access)",
            "mitre_attack": "T1021.001 — Remote Desktop Protocol / T1110 — Brute Force",
            "descricao_tecnica": "Porta RDP (TCP/3389) acessível diretamente. Serviços RDP expostos são alvo constante de ataques automatizados de força bruta, credential stuffing e invasão por ransomware.",
            "impacto": "Acesso interativo completo ao servidor/estação, elevação de privilégios e comprometimento total do ambiente.",
            "passos_remediacao": [
                "Bloqueie RDP direto na borda/firewall e permita acesso exclusivamente via VPN corporativa com MFA.",
                "Ative NLA (Network Level Authentication) nas propriedades de Área de Trabalho Remota.",
                "Configure política de bloqueio de conta após tentativas inválidas (Account Lockout) e limite quem pertence ao grupo Remote Desktop Users.",
                "Monitore eventos Windows ID 4625 (falha de logon) e 4624 tipo 10.",
            ],
            "comando_validacao": "Get-NetFirewallRule -DisplayGroup 'Remote Desktop' | Select DisplayName, Enabled, Profile",
        },
    ),
    (
        ("rtsp", "554", "cftv", "câmera", "camera"),
        {
            "cve_cwe": "CWE-306 (Missing Authentication) / CWE-798 (Default Credentials)",
            "cvss_score": 8.2,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
            "owasp": "OWASP IoT Top 10 — I1/I2 (Weak Passwords & Insecure Network Services)",
            "cis_control": "CIS v8 12.2 (Network Segmentation — VLAN CFTV)",
            "mitre_attack": "T1125 — Video Capture / T1190 — Exploit Public-Facing Application",
            "descricao_tecnica": "Serviço RTSP (TCP/554) de câmeras IP ou DVR/NVR acessível fora de uma VLAN isolada ou com risco de credenciais padrão/UPnP ativo.",
            "impacto": "Visualização indevida de câmeras de segurança, violação de privacidade (LGPD) e uso do DVR/câmera como pivô para invadir a rede corporativa.",
            "passos_remediacao": [
                "Isole todas as câmeras IP e NVRs em uma VLAN dedicada de CFTV sem acesso direto à internet.",
                "Troque 100% das senhas de fábrica por senhas únicas de 14+ caracteres e desative usuários convidados/RTSP anônimo.",
                "Desative UPnP e redirecionamentos de porta manuais no roteador; acesse via VPN corporativa.",
                "Atualize o firmware do DVR/NVR e das câmeras para a versão mais recente do fabricante.",
            ],
            "comando_validacao": "Test-NetConnection -ComputerName IP_CAMERA -Port 554",
        },
    ),
    (
        ("winbox", "8291", "mikrotik"),
        {
            "cve_cwe": "CWE-284 (Improper Access Control)",
            "cvss_score": 8.5,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
            "owasp": "OWASP A01:2021 — Broken Access Control",
            "cis_control": "CIS v8 12.3 (Securely Manage Network Infrastructure)",
            "mitre_attack": "T1190 — Exploit Public-Facing Application",
            "descricao_tecnica": "Serviço Winbox (TCP/8291) do MikroTik RouterOS detectado aberto. Portas de gerência expostas permitem ataques de força bruta e exploração de versões desatualizadas do RouterOS.",
            "impacto": "Sequestro do roteador de borda, alteração de DNS/rotas, abertura de túneis maliciosos e indisponibilidade da rede.",
            "passos_remediacao": [
                "Restrinja o serviço Winbox apenas à VLAN/IP de gerência em IP > Services > winbox (Available From).",
                "Crie regra no firewall Filter (chain=input) bloqueando TCP/8291 vindo da WAN e de VLANs não autorizadas.",
                "Atualize o RouterOS para a branch Stable/Long-Term mais recente e desative Telnet/FTP/API não utilizados.",
            ],
            "comando_validacao": "/ip service print; /ip firewall filter print where dst-port=8291",
        },
    ),
    (
        ("mqtt", "1883"),
        {
            "cve_cwe": "CWE-306 / CWE-319 (Cleartext IoT Broker)",
            "cvss_score": 7.8,
            "cvss_vetor": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
            "owasp": "OWASP IoT Top 10 — I7 (Insecure Data Transfer)",
            "cis_control": "CIS v8 12.2 (IoT Network Segmentation)",
            "mitre_attack": "T1040 — Network Sniffing / T1565 — Data Manipulation",
            "descricao_tecnica": "Broker MQTT na porta 1883 sem criptografia TLS. Permite leitura e publicação de tópicos de sensores/automação por qualquer dispositivo na mesma rede.",
            "impacto": "Acionamento indevido de relés/alarmes, leitura de telemetria e sabotagem de automação.",
            "passos_remediacao": [
                "Migre o broker para MQTTS (porta 8883 com TLS 1.2+).",
                "Desative acesso anônimo (allow_anonymous false) e configure usuário/senha ou certificado por dispositivo.",
                "Isole dispositivos IoT em VLAN própria com ACLs restritas ao IP do broker.",
            ],
            "comando_validacao": "Test-NetConnection -ComputerName IP_BROKER -Port 1883",
        },
    ),
    (
        ("ssh", "porta 22"),
        {
            "cve_cwe": "CWE-287 (Improper Authentication)",
            "cvss_score": 4.3,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "owasp": "OWASP A07:2021 — Identification and Authentication Failures",
            "cis_control": "CIS v8 4.1 (Secure Configuration)",
            "mitre_attack": "T1021.004 — SSH / T1110 — Brute Force",
            "descricao_tecnica": "Serviço SSH (TCP/22) acessível. Embora criptografado, precisa estar protegido contra força bruta e login root por senha.",
            "impacto": "Acesso administrativo caso existam senhas fracas ou contas padrão habilitadas.",
            "passos_remediacao": [
                "Em /etc/ssh/sshd_config defina: PermitRootLogin no e PasswordAuthentication no (use chaves Ed25519/RSA).",
                "Restrinja TCP/22 por firewall/ACL apenas aos IPs de gerência ou VPN.",
                "Ative Fail2ban ou rate-limit para bloquear tentativas repetidas.",
            ],
            "comando_validacao": "sshd -T | grep -E 'permitrootlogin|passwordauthentication'",
        },
    ),
    (
        ("backup", "ransomware", "3-2-1-1-0"),
        {
            "cve_cwe": "CWE-693 (Protection Mechanism Failure)",
            "cvss_score": 9.0,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:H",
            "owasp": "NIST CSF 2.0 — Recover (RC.RP)",
            "cis_control": "CIS v8 11.4 (Establish and Maintain an Isolated Instance of Recovery Data)",
            "mitre_attack": "T1486 — Data Encrypted for Impact / T1490 — Inhibit System Recovery",
            "descricao_tecnica": "Ausência de validação de backup imutável/offline seguindo a regra 3-2-1-1-0.",
            "impacto": "Em caso de ransomware ou falha crítica de storage, a empresa pode perder dados permanentemente ou ficar dias parada.",
            "passos_remediacao": [
                "Configure 3 cópias dos dados em 2 mídias diferentes, sendo 1 offsite e 1 imutável (Object Lock/WORM ou offline).",
                "Use credenciais dedicadas e isoladas do Active Directory para o servidor de backup.",
                "Execute teste real de restauração mensalmente e registre evidência no checklist CIS.",
            ],
            "comando_validacao": "Verificar último job de backup imutável e registrar log do teste de restore mensal.",
        },
    ),
    (
        ("2fa", "mfa", "credenciais", "força bruta", "iam"),
        {
            "cve_cwe": "CWE-308 (Use of Single-factor Authentication)",
            "cvss_score": 8.0,
            "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:L",
            "owasp": "OWASP A07:2021 — Identification and Authentication Failures",
            "cis_control": "CIS v8 6.3 / 6.5 (Require MFA for Externally-Exposed & Admin Accounts)",
            "mitre_attack": "T1078 — Valid Accounts / T1110.004 — Credential Stuffing",
            "descricao_tecnica": "Contas ativas sem autenticação em dois fatores (2FA/TOTP) habilitada.",
            "impacto": "Se uma senha vazar em phishing ou reutilização, o invasor entra diretamente na conta sem nenhuma barreira adicional.",
            "passos_remediacao": [
                "Ative a exigência de 2FA (TOTP) na política de segurança da empresa.",
                "Oriente cada colaborador a configurar o autenticador no ícone de cadeado do sistema.",
                "Revogue sessões antigas e troque senhas provisórias ou compartilhadas.",
            ],
            "comando_validacao": "Conferir na aba Gov-Key e Gestão de Equipe se 100% dos usuários estão com selo '2FA Ativo'.",
        },
    ),
]


def _enriquecer_achado_patchbot(item: dict[str, Any]) -> dict[str, Any]:
    """Enriquece um achado com dossiê técnico completo do Patch-Bot (CVSS, CWE, OWASP, CIS, MITRE, SLA, passos e comando)."""
    enr = dict(item)
    sev = str(enr.get("severidade") or "Média")
    sla_padrao, cvss_padrao = _PATCHBOT_SLA_POR_SEV.get(sev, ("30 dias", 5.0))
    texto_busca = " ".join([
        str(enr.get("titulo") or ""),
        str(enr.get("categoria") or ""),
        str(enr.get("recomendacao") or ""),
        str(enr.get("evidencia") or ""),
    ]).lower()

    kb_match: dict[str, Any] | None = None
    for keywords, meta in _PATCHBOT_KB_REGRAS:
        if any(k in texto_busca for k in keywords):
            kb_match = meta
            break

    alvo_txt = str(enr.get("alvo") or "alvo-afetado").strip()
    if kb_match:
        enr.setdefault("cve_cwe", "")
        if not enr["cve_cwe"]:
            enr["cve_cwe"] = kb_match["cve_cwe"]
        if not enr.get("cvss_score"):
            enr["cvss_score"] = kb_match["cvss_score"]
        enr["cvss_vetor"] = enr.get("cvss_vetor") or kb_match["cvss_vetor"]
        enr["owasp"] = enr.get("owasp") or kb_match["owasp"]
        enr["cis_control"] = enr.get("cis_control") or kb_match["cis_control"]
        enr["mitre_attack"] = enr.get("mitre_attack") or kb_match["mitre_attack"]
        enr["descricao_tecnica"] = enr.get("descricao_tecnica") or kb_match["descricao_tecnica"]
        enr["impacto"] = enr.get("impacto") or kb_match["impacto"]
        enr["passos_remediacao"] = enr.get("passos_remediacao") or list(kb_match["passos_remediacao"])
        cmd = str(enr.get("comando_validacao") or kb_match["comando_validacao"])
        if alvo_txt and alvo_txt not in {"-", "Ambiente Interno", "Ambiente da Empresa", "Verificar Parque / Rede"}:
            alvo_host = _normalizar_dominio_escopo(alvo_txt) or alvo_txt
            cmd = cmd.replace("SEU_DOMINIO", alvo_host).replace("IP_ALVO", alvo_host).replace("IP_CAMERA", alvo_host).replace("IP_BROKER", alvo_host)
        enr["comando_validacao"] = cmd
    else:
        enr["cve_cwe"] = enr.get("cve_cwe") or "CWE-693 (Revisão de Segurança)"
        enr["cvss_score"] = enr.get("cvss_score") or cvss_padrao
        enr["cvss_vetor"] = enr.get("cvss_vetor") or "Estimativa baseada na severidade classificada"
        enr["owasp"] = enr.get("owasp") or "OWASP / Boas Práticas de Hardening"
        enr["cis_control"] = enr.get("cis_control") or "CIS v8 7.1 (Continuous Vulnerability Management)"
        enr["mitre_attack"] = enr.get("mitre_attack") or "Superfície de Ataque / Gestão de Exposição"
        enr["descricao_tecnica"] = enr.get("descricao_tecnica") or (
            f"Achado de severidade {sev} identificado na categoria '{enr.get('categoria') or 'Geral'}' afetando '{alvo_txt}'."
        )
        enr["impacto"] = enr.get("impacto") or (
            "Exposição operacional ou de segurança que pode comprometer confidencialidade, integridade ou disponibilidade caso não seja tratada dentro do SLA."
        )
        rec = str(enr.get("recomendacao") or "").strip()
        enr["passos_remediacao"] = enr.get("passos_remediacao") or [
            rec or "Avaliar o ativo afetado e aplicar a correção/patch recomendado pelo fabricante.",
            "Validar que não houve impacto colateral após aplicar a mitigação.",
            "Reexecutar a auditoria no Byte-Scanner ou Auto-Shield e anexar evidência nas notas de correção.",
        ]
        enr["comando_validacao"] = enr.get("comando_validacao") or f"Reauditar alvo '{alvo_txt}' no Byte-Scanner após aplicar a mitigação."

    enr["sla_recomendado"] = enr.get("prazo_sla") or enr.get("sla_recomendado") or sla_padrao
    enr["origem"] = enr.get("origem") or (
        "Byte-Scanner / Varredura" if enr.get("auditoria_id") else (
            "Purple-Bot (Simulação)" if "[Simulação" in str(enr.get("titulo") or "") else (
                "Wiki-Core (Threat Intel)" if "[Radar Cyber]" in str(enr.get("titulo") or "") else "Registro Manual"
            )
        )
    )
    enr.setdefault("evidencia", "")
    enr.setdefault("responsavel", "")
    enr.setdefault("prazo_sla", "")
    enr.setdefault("notas_remediacao", "")
    return enr

# Portas avaliadas em auditorias defensivas internas (somente detecção de exposição de serviços e protocolos)
_PORTAS_AUDITORIA_DEFENSIVA: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "Alta", "Protocolo sem criptografia: migrar para SFTP/FTPS e desativar acesso anônimo."),
    22: ("SSH", "Baixa", "Manter autenticação por chave SSH e desabilitar login root por senha."),
    23: ("Telnet", "Crítica", "Protocolo em texto claro: desativar Telnet imediatamente e migrar para SSH."),
    25: ("SMTP", "Média", "Restringir relay aberto, exigir TLS (STARTTLS) e configurar SPF/DKIM/DMARC."),
    53: ("DNS", "Média", "Restringir recursão DNS apenas à rede interna e bloquear transferência de zona (AXFR)."),
    80: ("HTTP", "Média", "Redirecionar interface administrativa para HTTPS/TLS com certificado válido."),
    110: ("POP3", "Alta", "Protocolo de e-mail em texto claro: migrar para POP3S (995) ou IMAPS (993)."),
    135: ("MSRPC", "Alta", "Restringir RPC do Windows apenas à LAN/VLAN corporativa via firewall."),
    139: ("NetBIOS", "Alta", "Desativar NetBIOS sobre TCP/IP quando não necessário e isolar na LAN."),
    143: ("IMAP", "Média", "Exigir STARTTLS ou migrar para IMAPS (porta 993)."),
    443: ("HTTPS", "Informativa", "Verificar validade do certificado TLS, cifras fortes e headers de segurança."),
    445: ("SMB", "Alta", "Restringir SMB/CIFS à rede interna isolada e bloquear SMBv1 para prevenir ransomware."),
    465: ("SMTPS", "Informativa", "Verificar certificado TLS válido e autenticação SMTP obrigatória."),
    554: ("RTSP (CFTV)", "Alta", "Segmentar câmeras em VLAN isolada, exigir autenticação forte e usar túnel/VPN."),
    587: ("SMTP Submission", "Informativa", "Exigir STARTTLS e autenticação forte para envio de e-mails."),
    631: ("IPP (Impressora)", "Baixa", "Restringir painel de impressão à VLAN de escritório e exigir senha admin."),
    993: ("IMAPS", "Informativa", "Verificar validade do certificado TLS e ativar 2FA nas contas."),
    995: ("POP3S", "Informativa", "Verificar certificado TLS e preferir IMAPS com MFA."),
    1433: ("MSSQL", "Crítica", "Nunca expor banco de dados diretamente; restringir apenas aos servidores de aplicação."),
    1883: ("MQTT (IoT)", "Alta", "Ativar autenticação e TLS (MQTTS porta 8883) para dispositivos IoT."),
    3306: ("MySQL / MariaDB", "Crítica", "Bloquear acesso externo ao banco; permitir apenas localhost/VLAN de aplicação com TLS."),
    3389: ("RDP", "Alta", "Nunca expor RDP diretamente; exigir VPN + MFA + NLA."),
    5432: ("PostgreSQL", "Crítica", "Restringir pg_hba.conf apenas aos IPs autorizados e exigir SSL."),
    5900: ("VNC", "Alta", "Nunca expor VNC sem túnel SSH/VPN e senha forte."),
    6379: ("Redis", "Crítica", "Restringir bind ao localhost/rede privada e exigir ACL/senha forte."),
    8080: ("HTTP Alt / Painel", "Média", "Validar se painel web possui autenticação forte e acesso restrito por firewall."),
    8291: ("Winbox (MikroTik)", "Alta", "Restringir Winbox apenas à VLAN/IP de gerência (Management) e desativar na WAN."),
    8443: ("HTTPS Alt", "Informativa", "Conferir certificado TLS e controle de acesso ao painel administrativo."),
    8883: ("MQTTS (IoT TLS)", "Informativa", "Verificar certificado TLS e credenciais individuais por dispositivo IoT."),
    9100: ("JetDirect (Impressora)", "Média", "Isolar impressoras de rede em VLAN própria para evitar abuso de spooler."),
}

CYBER_KNOWLEDGE_BASE: list[dict[str, Any]] = [
    {
        "id": "kb_zerotrust",
        "categoria": "Arquitetura & Rede",
        "nivel": "Essencial",
        "atualizado_em": "2026-10",
        "titulo": "Zero Trust & Microssegmentação por VLANs (TI, CFTV, IoT e Gerência)",
        "resumo": "Nunca misture câmeras IP, sensores IoT, visitantes e servidores na mesma VLAN.",
        "conteudo": (
            "1. Crie VLANs dedicadas: VLAN Gerência/NOC, VLAN Corporativa/TI, VLAN CFTV/Alarmes, VLAN IoT e VLAN Visitantes.\n"
            "2. Aplique firewall inter-VLAN com bloqueio padrão (Deny-All) liberando apenas portas estritamente necessárias (ex.: NVR -> Câmeras na 554).\n"
            "3. Bloqueie saída direta à internet de DVRs, câmeras e sensores IoT; prefira acesso remoto via VPN corporativa com MFA."
        ),
        "tags": ["VLAN", "Zero Trust", "Segmentação", "Firewall"],
    },
    {
        "id": "kb_cftv_iot",
        "categoria": "Automação & IoT",
        "nivel": "Crítico",
        "atualizado_em": "2026-10",
        "titulo": "Hardening de Câmeras IP, DVRs/NVRs, Alarmes e Dispositivos IoT",
        "resumo": "Elimine senhas de fábrica, UPnP, RTSP anônimo e portas abertas via P2P inseguro.",
        "conteudo": (
            "1. Altere imediatamente senhas padrão (admin/12345, etc.) usando senhas únicas de 14+ caracteres.\n"
            "2. Desative UPnP no roteador e no DVR/NVR para evitar exposição automática de portas na internet.\n"
            "3. Desabilite serviços não utilizados (Telnet, SSH aberto, ONVIF sem autenticação, cloud P2P quando houver VPN).\n"
            "4. Para centrais de alarme e controle de acesso: monitore queda de energia/bateria e falha de enlace Ethernet/GPRS."
        ),
        "tags": ["CFTV", "IoT", "RTSP", "ONVIF", "Alarmes"],
    },
    {
        "id": "kb_ransomware",
        "categoria": "Defesa & Continuidade",
        "nivel": "Crítico",
        "atualizado_em": "2026-10",
        "titulo": "Defesa Anti-Ransomware & Estratégia de Backup 3-2-1-1-0",
        "resumo": "Backups imutáveis/offline e bloqueio de SMB/RDP expostos são a principal barreira.",
        "conteudo": (
            "1. Regra 3-2-1-1-0: 3 cópias dos dados, 2 mídias diferentes, 1 fora do local (nuvem/offsite), 1 cópia IMUTÁVEL/air-gapped e 0 erros em testes de restauração.\n"
            "2. Desative SMBv1, restrinja porta 445 e jamais exponha RDP (3389) diretamente na internet.\n"
            "3. Implemente EDR/Antivírus gerenciado, MFA em todos os acessos administrativos e princípio do menor privilégio."
        ),
        "tags": ["Ransomware", "Backup", "Imutabilidade", "EDR"],
    },
    {
        "id": "kb_isp_noc",
        "categoria": "Provedores (ISP)",
        "nivel": "Avançado",
        "atualizado_em": "2026-10",
        "titulo": "Segurança para Provedores: BCP38, RPKI, MikroTik/OLT & Proteção CGNAT",
        "resumo": "Boas práticas de borda, gerência OOB e proteção contra amplificação DDoS em ISPs.",
        "conteudo": (
            "1. Aplique BCP38/uRPF na borda e nos concentradores PPPoE/IPoE para impedir spoofing de IP.\n"
            "2. Valide rotas BGP com RPKI (ROA) e filtros IRR nos upstreams/IX.br.\n"
            "3. Isole portas de gerência (Winbox 8291, SSH, TR-069/ACS, SNMP, OLT Web) apenas para a rede de gerência/VPN NOC.\n"
            "4. Guarde logs de CGNAT conforme Marco Civil da Internet em servidor syslog seguro e sincronizado via NTP."
        ),
        "tags": ["ISP", "BCP38", "RPKI", "MikroTik", "OLT"],
    },
    {
        "id": "kb_owasp_web",
        "categoria": "Web & APIs",
        "nivel": "Essencial",
        "atualizado_em": "2026-10",
        "titulo": "OWASP Top 10, TLS 1.3 & Cabeçalhos de Segurança HTTP",
        "resumo": "Como auditar certificados SSL/TLS e headers defensivos de sistemas web e painéis.",
        "conteudo": (
            "1. Exija HTTPS (TLS 1.2/1.3) com renovação automática antes de expirar e redirecionamento 301 de HTTP.\n"
            "2. Configure headers obrigatórios: Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Content-Type-Options: nosniff, X-Frame-Options e Referrer-Policy.\n"
            "3. Valide autenticação forte, controle de acesso por função (RBAC) e proteção contra SSRF/injeções."
        ),
        "tags": ["OWASP", "TLS", "HSTS", "CSP", "API"],
    },
    {
        "id": "kb_cis_nist",
        "categoria": "Governança & Normas",
        "nivel": "Estratégico",
        "atualizado_em": "2026-10",
        "titulo": "CIS Controls v8 & NIST Cybersecurity Framework 2.0",
        "resumo": "Os 6 pilares (Govern, Identify, Protect, Detect, Respond, Recover) aplicados a PMEs e ISPs.",
        "conteudo": (
            "1. Govern: política de segurança aprovada pela direção e escopo formal de auditorias.\n"
            "2. Identify: inventário contínuo de ativos TI, rede, CFTV e IoT.\n"
            "3. Protect: MFA, patching de firmware, gestão de privilégios e backups.\n"
            "4. Detect/Respond/Recover: logs centralizados, monitoramento de alertas e planos de recuperação testados."
        ),
        "tags": ["CIS v8", "NIST CSF 2.0", "Governança"],
    },
    {
        "id": "kb_lgpd",
        "categoria": "Conformidade (LGPD)",
        "nivel": "Essencial",
        "atualizado_em": "2026-10",
        "titulo": "LGPD na Prática para TI, Assistências e Provedores",
        "resumo": "Segregação de dados pessoais, minimização, anonimização de relatórios e trilha de auditoria.",
        "conteudo": (
            "1. Aplique menor privilégio: técnicos sem função financeira não devem ver valores ou dados fiscais desnecessários.\n"
            "2. Utilize anonimização em relatórios compartilhados externamente e controle links públicos sem expor dados sensíveis.\n"
            "3. Registre evidências de movimentações, laudos e autorizações formais de acesso/auditoria."
        ),
        "tags": ["LGPD", "Privacidade", "RBAC", "Auditoria"],
    },
    {
        "id": "kb_ir_playbook",
        "categoria": "Resposta a Incidentes",
        "nivel": "Operacional",
        "atualizado_em": "2026-10",
        "titulo": "Playbook Rápido de Resposta a Incidentes (Contenção -> Erradicação -> Recuperação)",
        "resumo": "Passo a passo para agir em caso de invasão de câmera/roteador, phishing ou ransomware.",
        "conteudo": (
            "1. Contenção: isole a VLAN ou desconecte o cabo/Wi-Fi do host comprometido sem desligá-lo se precisar preservar logs.\n"
            "2. Credenciais: revogue sessões ativas, troque senhas administrativas e chaves de API.\n"
            "3. Erradicação & Recuperação: atualize firmware/SO, restaure backup limpo validado e registre o laudo/lições aprendidas."
        ),
        "tags": ["Playbook", "SOC", "Incidente", "Contenção"],
    },
]

CYBER_COMPLIANCE_TEMPLATE: list[dict[str, Any]] = [
    {"id": "chk_mfa", "framework": "CIS v8 / NIST", "controle": "MFA obrigatório para administradores, VPN e e-mail corporativo", "status": "Pendente", "responsavel": ""},
    {"id": "chk_backup", "framework": "CIS v8 / NIST", "controle": "Backup 3-2-1-1-0 com cópia imutável/offline e teste mensal de restore", "status": "Pendente", "responsavel": ""},
    {"id": "chk_vlan_iot", "framework": "CFTV & IoT", "controle": "Câmeras IP, DVRs, alarmes e IoT isolados em VLAN dedicada sem acesso direto externo", "status": "Pendente", "responsavel": ""},
    {"id": "chk_senhas_padrao", "framework": "CFTV & IoT", "controle": "100% das senhas padrão de fábrica trocadas em roteadores, ONUs, câmeras e nobreaks", "status": "Pendente", "responsavel": ""},
    {"id": "chk_tls_headers", "framework": "OWASP / Web", "controle": "Certificados HTTPS válidos e cabeçalhos HSTS/CSP/X-Frame ativos", "status": "Pendente", "responsavel": ""},
    {"id": "chk_patching", "framework": "CIS v8", "controle": "Rotina mensal de atualização de firmware (OLT, firewall, NVR) e patches críticos", "status": "Pendente", "responsavel": ""},
    {"id": "chk_logs_cgnat", "framework": "LGPD / ISP", "controle": "Logs de acesso, firewall e CGNAT centralizados com sincronismo NTP", "status": "Pendente", "responsavel": ""},
    {"id": "chk_termo_auditoria", "framework": "Governança", "controle": "Termo de autorização formal do gestor registrado antes de auditorias ativas de rede", "status": "Pendente", "responsavel": ""},
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _calcular_status_automacao(checks: dict[str, bool], status_manual: str | None = None) -> str:
    if status_manual in AUTOMACAO_STATUS:
        return status_manual
    positivos = sum(1 for v in checks.values() if bool(v))
    if positivos >= 4:
        return "Conforme"
    if positivos >= 2:
        return "Alerta"
    return "Crítico"


class LocalSecurityOpsStore:
    """Armazenamento atômico local para os setores de Automação e Cibersegurança."""

    def __init__(self, path: str | Path | None = None):
        self._custom_path = Path(path) if path else None

    @property
    def path(self) -> Path:
        if self._custom_path is not None:
            return self._custom_path
        return get_data_dir() / "security_ops_db.json"

    @staticmethod
    def _empty() -> dict:
        return {
            "version": 1,
            "automacao_ativos": [],
            "cyber_auditorias": [],
            "cyber_achados": [],
            "cyber_checklists": [],
            "cyber_kb": [],
            "cyber_automacoes": [],
            "cyber_pesquisas_google": [],
            "cyber_google_config": [],
        }

    def _read_unlocked(self) -> dict:
        if not self.path.exists():
            return self._empty()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Erro ao ler {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            return self._empty()
        for col in _VALID_COLLECTIONS:
            if not isinstance(data.get(col), list):
                data[col] = []
        return data

    def _write_unlocked(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tf:
                temp_path = Path(tf.name)
                json.dump(data, tf, ensure_ascii=False, allow_nan=False, indent=2)
                tf.write("\n")
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(temp_path, self.path)
        except Exception:
            if temp_path and temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise

    def ensure(self) -> None:
        with _SEC_OPS_LOCK:
            if not self.path.exists():
                self._write_unlocked(self._empty())

    def list_items(self, collection: str, tenant_id: str) -> list[dict]:
        if collection not in _VALID_COLLECTIONS:
            raise ValueError("Coleção inválida.")
        with _SEC_OPS_LOCK:
            return [
                dict(row)
                for row in self._read_unlocked()[collection]
                if row.get("tenant_id") == tenant_id
            ]

    def get_item(self, collection: str, item_id: str, tenant_id: str) -> dict | None:
        for row in self.list_items(collection, tenant_id):
            if row.get("id") == item_id:
                return row
        return None

    def upsert_item(self, collection: str, item: dict, tenant_id: str) -> dict:
        if collection not in _VALID_COLLECTIONS:
            raise ValueError("Coleção inválida.")
        with _SEC_OPS_LOCK:
            data = self._read_unlocked()
            row = dict(item)
            row["tenant_id"] = tenant_id
            rows = data[collection]
            for idx, existing in enumerate(rows):
                if existing.get("id") == row["id"] and existing.get("tenant_id") == tenant_id:
                    rows[idx] = row
                    self._write_unlocked(data)
                    return dict(row)
            rows.append(row)
            self._write_unlocked(data)
            return dict(row)

    def update_item(
        self, collection: str, item_id: str, updates: dict, tenant_id: str
    ) -> dict | None:
        if collection not in _VALID_COLLECTIONS:
            raise ValueError("Coleção inválida.")
        with _SEC_OPS_LOCK:
            data = self._read_unlocked()
            for row in data[collection]:
                if row.get("id") == item_id and row.get("tenant_id") == tenant_id:
                    row.update(updates)
                    row["tenant_id"] = tenant_id
                    self._write_unlocked(data)
                    return dict(row)
        return None

    def delete_item(self, collection: str, item_id: str, tenant_id: str) -> bool:
        if collection not in _VALID_COLLECTIONS:
            raise ValueError("Coleção inválida.")
        with _SEC_OPS_LOCK:
            data = self._read_unlocked()
            antes = len(data[collection])
            data[collection] = [
                row
                for row in data[collection]
                if not (row.get("id") == item_id and row.get("tenant_id") == tenant_id)
            ]
            if len(data[collection]) < antes:
                self._write_unlocked(data)
                return True
            return False


class FirestoreSecurityOpsStore:
    """Armazenamento Cloud Firestore para Automação e Cibersegurança."""

    def __init__(self, db: Any = None):
        self._db = db

    @property
    def db(self):
        if self._db is None:
            from firebase_backend import get_firestore_client

            self._db = get_firestore_client()
        return self._db

    def _col_ref(self, tenant_id: str, collection: str):
        if collection not in _VALID_COLLECTIONS:
            raise ValueError("Coleção inválida.")
        return self.db.collection("tenants").document(tenant_id).collection(collection)

    def list_items(self, collection: str, tenant_id: str) -> list[dict]:
        rows: list[dict] = []
        for doc in self._col_ref(tenant_id, collection).stream():
            data = dict(doc.to_dict() or {})
            data.setdefault("id", doc.id)
            data["tenant_id"] = tenant_id
            rows.append(data)
        return rows

    def get_item(self, collection: str, item_id: str, tenant_id: str) -> dict | None:
        snap = self._col_ref(tenant_id, collection).document(item_id).get()
        if not snap.exists:
            return None
        data = dict(snap.to_dict() or {})
        data.setdefault("id", item_id)
        data["tenant_id"] = tenant_id
        return data

    def upsert_item(self, collection: str, item: dict, tenant_id: str) -> dict:
        row = dict(item)
        row["tenant_id"] = tenant_id
        self._col_ref(tenant_id, collection).document(row["id"]).set(row)
        return dict(row)

    def update_item(
        self, collection: str, item_id: str, updates: dict, tenant_id: str
    ) -> dict | None:
        ref = self._col_ref(tenant_id, collection).document(item_id)
        snap = ref.get()
        if not snap.exists:
            return None
        payload = dict(updates)
        payload["tenant_id"] = tenant_id
        ref.update(payload)
        updated = dict(ref.get().to_dict() or {})
        updated.setdefault("id", item_id)
        updated["tenant_id"] = tenant_id
        return updated

    def delete_item(self, collection: str, item_id: str, tenant_id: str) -> bool:
        ref = self._col_ref(tenant_id, collection).document(item_id)
        snap = ref.get()
        if not snap.exists:
            return False
        ref.delete()
        return True


_local_sec_store = LocalSecurityOpsStore()


def get_security_ops_store():
    if get_storage_backend() == "firebase":
        return FirestoreSecurityOpsStore()
    return _local_sec_store


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or str(ip_obj) == "169.254.169.254"
    )


def _normalizar_dominio_escopo(entry: str) -> str:
    """Extrai o hostname limpo mesmo quando o usuário digita https://dominio.com.br/caminho:443."""
    bruto = (entry or "").strip().lower()
    if not bruto:
        return ""
    if "://" not in bruto and "/" in bruto:
        try:
            ipaddress.ip_network(bruto, strict=False)
            return ""
        except ValueError:
            pass
    candidato = bruto if "://" in bruto else f"https://{bruto}"
    parsed = urllib.parse.urlparse(candidato)
    host = (parsed.hostname or "").strip().strip(".").lstrip("*.")
    return host


def _host_matches_domain_scope(host: str, escopo_norm: list[str]) -> bool:
    host_l = host.lower().strip(".")
    host_sem_www = host_l[4:] if host_l.startswith("www.") else host_l
    for entry in escopo_norm:
        item = _normalizar_dominio_escopo(entry)
        if not item:
            continue
        try:
            ipaddress.ip_address(item)
            if item == host_l:
                return True
            continue
        except ValueError:
            pass
        item_sem_www = item[4:] if item.startswith("www.") else item
        if (
            host_l == item
            or host_l.endswith(f".{item}")
            or host_sem_www == item_sem_www
            or host_l.endswith(f".{item_sem_www}")
        ):
            return True
    return False


def verificar_operador_autorizado_govkey(
    tenant: dict,
    user_uid: str = "",
    user_email: str = "",
    is_admin: bool = False,
) -> None:
    """Valida se o colaborador atual foi autorizado pelo gestor no Gov-Key."""
    if is_admin:
        return
    gov = tenant.get("cyber_governanca") or {}
    autorizados_raw = gov.get("usuarios_autorizados") or []
    restringir = bool(gov.get("restringir_usuarios")) or bool(autorizados_raw)
    if not restringir:
        return
    autorizados = {str(u).strip().lower() for u in autorizados_raw if str(u).strip()}
    uid_norm = str(user_uid or "").strip().lower()
    email_norm = str(user_email or "").strip().lower()
    if (uid_norm and uid_norm in autorizados) or (email_norm and email_norm in autorizados):
        return
    raise PermissionError(
        "Acesso bloqueado pelo Gov-Key: seu usuário não está na lista de pessoas autorizadas pelo gestor para executar tarefas de cibersegurança."
    )


class NetworkAuditEngine:
    """Motor defensivo e autorizado para auditoria de postura de rede e Web/TLS."""

    @staticmethod
    def validar_alvo_autorizado(
        alvo: str, tipo_auditoria: str, escopo_autorizado: list[str] | None = None
    ) -> tuple[str, str]:
        raw = SecurityValidator.sanitizar_texto(alvo)
        if not raw:
            raise ValueError("Informe o alvo da auditoria (domínio/URL para Web/TLS ou IP/CIDR privado para Rede Local).")

        escopo_limpo = [
            SecurityValidator.sanitizar_texto(e)
            for e in (escopo_autorizado or [])
            if SecurityValidator.sanitizar_texto(e)
        ]

        if tipo_auditoria == "web_tls":
            url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").strip().lower().strip(".")
            if not host or host in {"localhost", "metadata.google.internal"} or host.endswith(".internal"):
                raise ValueError("Host inválido ou bloqueado pela proteção anti-SSRF.")
            try:
                ip_obj = ipaddress.ip_address(host)
                if _is_forbidden_ip(ip_obj) or ip_obj.is_private:
                    raise PermissionError("Auditorias Web/TLS exigem um domínio válido (IPs internos/loopback/metadata são bloqueados no modo Web).")
            except ValueError:
                if "." not in host:
                    raise ValueError("Informe um domínio válido (ex.: suaempresa.com.br).")
            if escopo_limpo and not _host_matches_domain_scope(host, escopo_limpo):
                raise PermissionError(
                    f"Domínio '{host}' não consta na restrição opcional de escopo definida pelo gestor."
                )
            return url, host

        if tipo_auditoria == "protocolos_pacotes":
            host_limpo = raw.strip().lower()
            if host_limpo in {"localhost", "metadata.google.internal"} or host_limpo.endswith(".internal"):
                raise PermissionError("Alvo proibido pela política anti-SSRF.")
            try:
                net = ipaddress.ip_network(host_limpo, strict=False)
                if net.version != 4 or not net.is_private:
                    raise PermissionError(
                        "Para inspeção de portas por IP/CIDR, utilize apenas faixas privadas IPv4 (RFC1918: 10.x, 172.16-31.x, 192.168.x)."
                    )
                if any(_is_forbidden_ip(addr) for addr in (net.network_address, net.broadcast_address)):
                    raise PermissionError("Endereço loopback, link-local ou reservado não é permitido.")
                if net.prefixlen < 24:
                    raise ValueError("Use no máximo blocos /24 (até 254 IPs por varredura).")
                if escopo_limpo:
                    redes_escopo = []
                    for entry in escopo_limpo:
                        try:
                            allowed_net = ipaddress.ip_network(entry, strict=False)
                            if allowed_net.version == 4:
                                redes_escopo.append(allowed_net)
                        except ValueError:
                            continue
                    if not redes_escopo or not any(net.subnet_of(allowed_net) for allowed_net in redes_escopo):
                        raise PermissionError(f"Sub-rede '{net}' fora da restrição de escopo configurada.")
                return str(net), "cidr"
            except ValueError:
                url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
                parsed = urllib.parse.urlparse(url)
                host = (parsed.hostname or "").strip().lower().strip(".")
                if not host or "." not in host or host in {"localhost", "metadata.google.internal"}:
                    raise ValueError("Informe um IP/CIDR privado (ex: 192.168.1.1) ou domínio válido (ex: empresa.com.br).")
                if escopo_limpo and not _host_matches_domain_scope(host, escopo_limpo):
                    raise PermissionError(f"Domínio '{host}' não consta na restrição de escopo definida pelo gestor.")
                return host, "host"

        # tipo_auditoria == "rede_privada"
        host_limpo = raw.strip().lower()
        if host_limpo in {"localhost", "metadata.google.internal"}:
            raise PermissionError("Alvo proibido pela política anti-SSRF.")

        try:
            net = ipaddress.ip_network(host_limpo, strict=False)
        except ValueError as exc:
            if "." in host_limpo or host_limpo.startswith(("http://", "https://")):
                raise ValueError(
                    f"Você informou um domínio/URL ('{raw}'), mas selecionou o modo 'Varredura de Rede Privada (IP/CIDR)'. Altere o modo para 'Web / TLS / Certificados & Headers OWASP' para auditar domínios!"
                ) from exc
            raise ValueError("Para auditoria de rede interna, informe um IP ou sub-rede CIDR privada válida (ex.: 192.168.1.0/24).") from exc

        if net.version != 4 or not net.is_private:
            raise PermissionError("Auditoria de rede aceita apenas faixas privadas IPv4 (RFC1918: 10.x, 172.16-31.x, 192.168.x).")
        if any(_is_forbidden_ip(addr) for addr in (net.network_address, net.broadcast_address)):
            raise PermissionError("Endereço loopback, link-local ou reservado não é permitido.")
        if net.prefixlen < 24:
            raise ValueError("Para segurança e agilidade, use no máximo blocos /24 (até 254 IPs por varredura).")

        if escopo_limpo:
            redes_escopo = []
            for entry in escopo_limpo:
                try:
                    allowed_net = ipaddress.ip_network(entry, strict=False)
                    if allowed_net.version == 4:
                        redes_escopo.append(allowed_net)
                except ValueError:
                    continue
            if redes_escopo and not any(net.subnet_of(allowed_net) for allowed_net in redes_escopo):
                raise PermissionError(
                    f"Sub-rede '{net}' não está incluída nos CIDRs restritos pelo gestor."
                )
            if not redes_escopo:
                raise PermissionError(
                    f"Sub-rede '{net}' fora da restrição de escopo configurada."
                )
        return str(net), str(net)

    @staticmethod
    def _validar_dns_anti_ssrf(host: str) -> None:
        """Impede que domínios externos apontem para IPs internos/loopback/metadata (DNS Rebinding / SSRF)."""
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        except OSError:
            return
        for info in infos:
            ip_txt = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(ip_txt)
                if _is_forbidden_ip(ip_obj) or ip_obj.is_private:
                    raise PermissionError(
                        f"Bloqueio Anti-SSRF: o domínio '{host}' resolve para endereço interno/reservado ({ip_txt})."
                    )
            except ValueError:
                continue

    @staticmethod
    def auditar_web_tls(url: str, host: str) -> dict[str, Any]:
        NetworkAuditEngine._validar_dns_anti_ssrf(host)
        achados: list[dict[str, Any]] = []
        ips_resolvidos: list[str] = []
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            seen_ip: set[str] = set()
            for info in infos:
                ip_txt = str(info[4][0])
                if ip_txt not in seen_ip:
                    seen_ip.add(ip_txt)
                    ips_resolvidos.append(ip_txt)
        except OSError:
            pass

        detalhes: dict[str, Any] = {
            "host": host,
            "url": url,
            "ips_resolvidos": ips_resolvidos[:10],
            "tls": {},
            "headers": {},
            "todos_headers": {},
        }
        score = 100

        # 1. Verificação passiva de certificado SSL/TLS
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    versao_tls = ssock.version() or ""
                    cifra_info = ssock.cipher()
                    detalhes["tls"]["versao"] = versao_tls
                    if cifra_info:
                        detalhes["tls"]["cifra"] = str(cifra_info[0])
                        detalhes["tls"]["bits"] = int(cifra_info[2]) if len(cifra_info) > 2 and cifra_info[2] else 0
                    subj_map = {k: v for pair in cert.get("subject", ()) for k, v in pair}
                    iss_map = {k: v for pair in cert.get("issuer", ()) for k, v in pair}
                    detalhes["tls"]["titular_cn"] = str(subj_map.get("commonName") or "")[:120]
                    detalhes["tls"]["emissor"] = str(
                        iss_map.get("organizationName") or iss_map.get("commonName") or ""
                    )[:120]
                    sans = [str(v) for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                    detalhes["tls"]["sans"] = sans[:15]
                    if cert.get("notBefore"):
                        detalhes["tls"]["valido_de"] = str(cert.get("notBefore"))
                    not_after = cert.get("notAfter")
                    if not_after:
                        detalhes["tls"]["valido_ate"] = str(not_after)
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        dias_rest = (exp_dt - datetime.utcnow()).days
                        detalhes["tls"]["dias_para_expirar"] = dias_rest
                        if dias_rest < 0:
                            score -= 35
                            achados.append({
                                "titulo": f"Certificado TLS expirado em {host}",
                                "severidade": "Crítica",
                                "categoria": "TLS / Criptografia",
                                "evidencia": f"Host: {host} • Válido até: {not_after} ({dias_rest} dia(s)) • Emissor: {detalhes['tls'].get('emissor') or '-'} • Protocolo: {versao_tls or '-'}",
                                "recomendacao": "Renovar imediatamente o certificado SSL/TLS no servidor ou proxy reverso.",
                            })
                        elif dias_rest <= 15:
                            score -= 15
                            achados.append({
                                "titulo": f"Certificado TLS expira em {dias_rest} dia(s)",
                                "severidade": "Alta",
                                "categoria": "TLS / Criptografia",
                                "evidencia": f"Host: {host} • Válido até: {not_after} ({dias_rest} dia(s) restantes) • Emissor: {detalhes['tls'].get('emissor') or '-'} • Protocolo: {versao_tls or '-'}",
                                "recomendacao": "Verificar automação ACME / Let's Encrypt antes do vencimento.",
                            })
        except Exception as exc:
            score -= 30
            detalhes["tls"]["erro"] = str(exc)[:180]
            achados.append({
                "titulo": f"Falha ao validar TLS/HTTPS em {host}",
                "severidade": "Alta",
                "categoria": "TLS / Criptografia",
                "evidencia": f"Host: {host}:443 • IPs: {', '.join(ips_resolvidos[:3]) or '-'} • Erro TLS: {str(exc)[:140]}",
                "recomendacao": "Confirmar porta 443 ativa e cadeia de certificação válida.",
            })

        # 2. Cabeçalhos HTTP defensivos (requisição única)
        try:
            t0 = time.monotonic()
            req = urllib.request.Request(
                url,
                method="GET",
                headers={"User-Agent": "SysFix-SecurityAuditor/2.8"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                detalhes["tempo_resposta_ms"] = int((time.monotonic() - t0) * 1000)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                detalhes["http_status"] = getattr(resp, "status", 200)
                detalhes["url_final"] = str(getattr(resp, "geturl", lambda: url)() or url)[:200]
                detalhes["servidor"] = str(hdrs.get("server") or "")[:120]
                detalhes["x_powered_by"] = str(hdrs.get("x-powered-by") or "")[:120]
                detalhes["todos_headers"] = {
                    k[:60]: str(v)[:240] for k, v in list(hdrs.items())[:30]
                }
                obrigatorios = [
                    ("strict-transport-security", "HSTS ausente (Strict-Transport-Security)", "Média", 10, "Ativar header HSTS para forçar conexões HTTPS."),
                    ("content-security-policy", "CSP ausente (Content-Security-Policy)", "Média", 10, "Definir Content-Security-Policy para mitigar XSS."),
                    ("x-content-type-options", "X-Content-Type-Options ausente", "Baixa", 6, "Definir X-Content-Type-Options: nosniff."),
                    ("x-frame-options", "X-Frame-Options ausente", "Baixa", 6, "Definir X-Frame-Options: DENY ou SAMEORIGIN contra clickjacking."),
                    ("referrer-policy", "Referrer-Policy ausente", "Informativa", 4, "Definir Referrer-Policy: strict-origin-when-cross-origin."),
                    ("permissions-policy", "Permissions-Policy ausente", "Informativa", 2, "Definir Permissions-Policy para restringir câmera/microfone/geolocalização."),
                ]
                for h_key, msg, sev, pen, rec in obrigatorios:
                    presente = h_key in hdrs
                    detalhes["headers"][h_key] = hdrs.get(h_key, "Ausente")
                    if not presente:
                        score -= pen
                        achados.append({
                            "titulo": f"{msg} em {host}",
                            "severidade": sev,
                            "categoria": "Headers Web / OWASP",
                            "evidencia": f"URL: {detalhes.get('url_final') or url} • HTTP {detalhes.get('http_status')} ({detalhes.get('tempo_resposta_ms', 0)} ms) • Header '{h_key}' ausente na resposta • Server: {detalhes.get('servidor') or 'Oculto'}",
                            "recomendacao": rec,
                        })
        except Exception as exc:
            detalhes["http_erro"] = str(exc)[:180]
            score -= 15
            achados.append({
                "titulo": f"Endpoint HTTP/HTTPS inacessível em {host}",
                "severidade": "Média",
                "categoria": "Disponibilidade / Web",
                "evidencia": f"URL: {url} • IPs DNS: {', '.join(ips_resolvidos[:3]) or '-'} • Erro HTTP: {str(exc)[:140]}",
                "recomendacao": "Verificar se o site está online e acessível publicamente.",
            })

        detalhes["diretorios"], ach_dirs, pen_dirs = NetworkAuditEngine.auditar_diretorios_expostos(url, host)
        if ach_dirs:
            achados.extend(ach_dirs)
            score -= min(35, pen_dirs)

        detalhes["achados"] = achados
        return {
            "score": max(0, min(100, score)),
            "hosts_ativos": 1,
            "portas_expostas": 1 if "http_status" in detalhes else 0,
            "detalhes": detalhes,
            "achados_detectados": achados,
        }

    @staticmethod
    def _sondar_porta(ip_str: str, porta: int, timeout: float = 0.35) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip_str, porta)) == 0

    @staticmethod
    def _sondar_porta_detalhada(ip_str: str, porta: int, timeout: float = 0.35) -> tuple[bool, int, str]:
        t0 = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip_str, porta)) != 0:
                return False, 0, ""
            lat_ms = max(1, int((time.monotonic() - t0) * 1000))
            banner = ""
            try:
                s.settimeout(0.25)
                raw = s.recv(160)
                if raw:
                    banner = SecurityValidator.sanitizar_texto(
                        raw.decode("utf-8", errors="ignore")
                    )[:120]
            except OSError:
                pass
            return True, lat_ms, banner

    @classmethod
    def auditar_rede_privada(cls, cidr: str) -> dict[str, Any]:
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = [str(h) for h in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
        if len(hosts) > 64:
            hosts = hosts[:64]

        portas = list(_PORTAS_AUDITORIA_DEFENSIVA.keys())
        descobertos: list[dict[str, Any]] = []
        achados: list[dict[str, Any]] = []
        penalidade = 0

        def _scan_host(ip_str: str) -> dict[str, Any] | None:
            abertas = []
            lat_min = 0
            for p in portas:
                try:
                    ok, lat_ms, banner = cls._sondar_porta_detalhada(ip_str, p)
                    if ok:
                        servico, sev, rec = _PORTAS_AUDITORIA_DEFENSIVA[p]
                        if not lat_min or lat_ms < lat_min:
                            lat_min = lat_ms
                        abertas.append({
                            "porta": p,
                            "servico": servico,
                            "severidade": sev,
                            "banner": banner,
                            "latencia_ms": lat_ms,
                            "recomendacao": rec,
                        })
                except OSError:
                    continue
            if not abertas:
                return None
            hostname = ""
            try:
                hostname = socket.gethostbyaddr(ip_str)[0][:120]
            except OSError:
                pass
            return {
                "ip": ip_str,
                "hostname": hostname,
                "latencia_ms": lat_min,
                "portas": abertas,
            }

        with ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(_scan_host, ip_str) for ip_str in hosts]
            for fut in as_completed(futs):
                res = fut.result()
                if res:
                    descobertos.append(res)

        descobertos.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))
        total_portas = sum(len(h["portas"]) for h in descobertos)

        for host_info in descobertos:
            for p_info in host_info["portas"]:
                porta = p_info["porta"]
                servico, sev, rec = _PORTAS_AUDITORIA_DEFENSIVA[porta]
                if sev in {"Crítica", "Alta", "Média"}:
                    penalidade += 20 if sev == "Crítica" else (12 if sev == "Alta" else 5)
                    hn = f" ({host_info['hostname']})" if host_info.get("hostname") else ""
                    bn = f" • Banner: {p_info['banner']}" if p_info.get("banner") else ""
                    achados.append({
                        "titulo": f"Serviço {servico} (porta {porta}) exposto em {host_info['ip']}",
                        "severidade": sev,
                        "categoria": "Superfície de Ataque / Rede",
                        "evidencia": f"Host: {host_info['ip']}{hn} • Porta TCP/{porta} ({servico}) aberta • Latência: {p_info.get('latencia_ms', 0)} ms{bn}",
                        "recomendacao": rec,
                    })

        score = max(0, min(100, 100 - min(85, penalidade)))
        return {
            "score": score,
            "hosts_ativos": len(descobertos),
            "portas_expostas": total_portas,
            "detalhes": {
                "cidr": cidr,
                "hosts_verificados": len(hosts),
                "hosts": descobertos,
                "achados": achados,
            },
            "achados_detectados": achados,
        }

    @staticmethod
    def _parse_portas_custom(portas_custom: str | None) -> list[int]:
        raw = str(portas_custom or "").strip()
        if not raw:
            return list(_PORTAS_AUDITORIA_DEFENSIVA.keys())
        portas: list[int] = []
        vistos: set[int] = set()
        for token in re.split(r"[\s,;]+", raw):
            if not token:
                continue
            if "-" in token:
                partes = token.split("-", 1)
                if partes[0].isdigit() and partes[1].isdigit():
                    ini, fim = int(partes[0]), int(partes[1])
                    if 1 <= ini <= fim <= 65535 and (fim - ini) <= 100:
                        for p in range(ini, fim + 1):
                            if p not in vistos and len(portas) < 100:
                                vistos.add(p)
                                portas.append(p)
            elif token.isdigit():
                p = int(token)
                if 1 <= p <= 65535 and p not in vistos and len(portas) < 100:
                    vistos.add(p)
                    portas.append(p)
        if not portas:
            raise ValueError("Lista de portas inválida. Use portas entre 1 e 65535 (ex: 22,80,443,3389 ou 8000-8020).")
        return portas

    @staticmethod
    def _inspecionar_protocolo_porta(
        alvo_ip: str, porta: int, server_hostname: str = "", timeout: float = 0.55
    ) -> dict[str, Any] | None:
        """Descobre se a porta está aberta e inspeciona respostas/pacotes somente-leitura do protocolo."""
        t0 = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((alvo_ip, porta)) != 0:
                return None
            lat_ms = max(1, int((time.monotonic() - t0) * 1000))
            raw_bytes = b""
            protocolo_detectado = ""
            tls_resumo = ""
            try:
                if porta in {443, 8443, 465, 993, 995, 8883}:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s.settimeout(1.2)
                    with ctx.wrap_socket(s, server_hostname=server_hostname or alvo_ip) as ssock:
                        versao = ssock.version() or "TLS"
                        cifra = ssock.cipher()
                        cifra_txt = f"{cifra[0]} ({cifra[2]} bits)" if cifra else ""
                        tls_resumo = f"{versao} {cifra_txt}".strip()
                        protocolo_detectado = f"TLS/{versao}"
                        if porta in {443, 8443}:
                            host_hdr = server_hostname or alvo_ip
                            ssock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: SysFix-Inspector/2.9\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore"))
                            raw_bytes = ssock.recv(1024)
                        else:
                            raw_bytes = ssock.recv(512)
                elif porta in {80, 8080, 8000, 8008, 8888}:
                    host_hdr = server_hostname or alvo_ip
                    s.settimeout(0.8)
                    s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: SysFix-Inspector/2.9\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore"))
                    raw_bytes = s.recv(1024)
                    protocolo_detectado = "HTTP"
                elif porta == 554:
                    s.settimeout(0.6)
                    s.sendall(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: SysFix-Inspector\r\n\r\n")
                    raw_bytes = s.recv(512)
                    protocolo_detectado = "RTSP"
                else:
                    s.settimeout(0.45)
                    raw_bytes = s.recv(512)
            except OSError:
                pass

        info_def = _PORTAS_AUDITORIA_DEFENSIVA.get(
            porta, (f"Porta TCP/{porta}", "Informativa", "Verificar se o serviço exposto nesta porta é necessário e restringir acesso por firewall.")
        )
        servico, sev, rec = info_def
        texto_decod = ""
        if raw_bytes:
            texto_decod = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").strip()[:600]
            if not protocolo_detectado:
                up = texto_decod.upper()
                if up.startswith("SSH-"):
                    protocolo_detectado = "SSH"
                elif up.startswith("HTTP/"):
                    protocolo_detectado = "HTTP"
                elif up.startswith("220 ") and "FTP" in up:
                    protocolo_detectado = "FTP"
                elif up.startswith("220 "):
                    protocolo_detectado = "SMTP"
                elif up.startswith("+OK"):
                    protocolo_detectado = "POP3"
                elif up.startswith("* OK"):
                    protocolo_detectado = "IMAP"
                elif up.startswith("RFB "):
                    protocolo_detectado = "VNC/RFB"
                else:
                    protocolo_detectado = servico

        hex_preview = " ".join(f"{b:02X}" for b in raw_bytes[:64]) if raw_bytes else ""
        banner_curto = SecurityValidator.sanitizar_texto(
            (texto_decod.splitlines()[0] if texto_decod else tls_resumo) or ""
        )[:140]

        portas_cripto = {22, 443, 465, 993, 995, 8443, 8883}
        is_cripto = bool(tls_resumo) or (porta == 22 and (texto_decod.upper().startswith("SSH-") or not texto_decod)) or (porta in portas_cripto)
        if is_cripto:
            status_cripto = f"Criptografado ({tls_resumo or protocolo_detectado or 'TLS/SSH'})"
        elif raw_bytes:
            status_cripto = "Texto Claro (Sem Criptografia — Conteúdo Visível)"
        else:
            status_cripto = "Sem Criptografia (Porta Aberta)"

        return {
            "porta": porta,
            "transporte": "TCP",
            "servico": servico,
            "protocolo_detectado": protocolo_detectado or servico,
            "severidade": sev,
            "latencia_ms": lat_ms,
            "bytes_recebidos": len(raw_bytes),
            "criptografado": is_cripto,
            "status_criptografia": status_cripto,
            "banner": banner_curto,
            "tls_resumo": tls_resumo,
            "pacote_texto": texto_decod,
            "pacote_hex": hex_preview,
            "recomendacao": rec,
        }

    @staticmethod
    def auditar_diretorios_expostos(
        url_base: str, host: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
        """Verifica (somente HEAD, sem baixar conteúdo) diretórios e caminhos sensíveis padrão OWASP no domínio."""
        NetworkAuditEngine._validar_dns_anti_ssrf(host)
        base = url_base.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"

        caminhos_padrao: list[tuple[str, str, str, int, str]] = [
            ("/.env", "Arquivo de Configuração Sensível", "Crítica", 25, "Bloquear imediatamente acesso público a arquivos '.env' no servidor web/proxy e rotacionar credenciais."),
            ("/.git/HEAD", "Repositório Git Exposto", "Crítica", 25, "Bloquear pasta '.git' no Nginx/Apache/Cloudflare para impedir vazamento de código-fonte."),
            ("/phpinfo.php", "Diagnóstico / Info Sensível", "Alta", 15, "Remover arquivo phpinfo.php do ambiente de produção."),
            ("/backup", "Diretório de Backup", "Alta", 15, "Remover backups públicos da raiz web e mover para armazenamento privado/imutável."),
            ("/server-status", "Monitoramento Interno Exposto", "Média", 10, "Restringir /server-status apenas ao localhost/IP administrativo."),
            ("/admin", "Painel Administrativo", "Média", 6, "Proteger painel administrativo com MFA, IP allowlist ou VPN corporativa."),
            ("/wp-admin", "Painel CMS (WordPress)", "Média", 5, "Restringir /wp-admin por IP/WAF e exigir 2FA."),
            ("/swagger", "Documentação de API", "Baixa", 4, "Desabilitar Swagger público em produção ou exigir autenticação."),
            ("/docs", "Documentação Interativa API", "Baixa", 3, "Avaliar se /docs deve ficar restrito ao ambiente interno/homologação."),
            ("/robots.txt", "Arquivo de Indexação", "Informativa", 0, "Revisar se robots.txt não lista caminhos administrativos internos."),
            ("/sitemap.xml", "Mapa do Site", "Informativa", 0, "Normal para SEO; garantir que apenas páginas públicas estejam listadas."),
            ("/.well-known/security.txt", "Política de Divulgação (RFC 9116)", "Informativa", 0, "Boa prática manter contato oficial de segurança em /.well-known/security.txt."),
        ]

        resultados: list[dict[str, Any]] = []
        achados_dir: list[dict[str, Any]] = []
        penalidade_total = 0

        def _check_path(item: tuple[str, str, str, int, str]) -> dict[str, Any]:
            caminho, categoria, sev_se_exposto, pen, rec = item
            alvo_url = f"{base}{caminho}"
            status_code = 0
            redirect_to = ""
            erro_txt = ""
            t0 = time.monotonic()
            try:
                req = urllib.request.Request(
                    alvo_url,
                    method="HEAD",
                    headers={"User-Agent": "SysFix-DirAuditor/2.9"},
                )
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    status_code = int(getattr(resp, "status", 200))
                    final_u = str(getattr(resp, "geturl", lambda: alvo_url)() or alvo_url)
                    if final_u.rstrip("/") != alvo_url.rstrip("/"):
                        redirect_to = final_u[:180]
            except urllib.error.HTTPError as he:
                status_code = int(he.code)
                redirect_to = str(he.headers.get("Location") or "")[:180]
            except Exception as exc:
                erro_txt = str(exc)[:100]
            lat_ms = max(1, int((time.monotonic() - t0) * 1000))

            acessivel = status_code in {200, 206} and not redirect_to
            if status_code in {200, 206}:
                situacao = "Acessível (200)" if not redirect_to else f"Redirecionado ({status_code})"
            elif status_code in {301, 302, 307, 308}:
                situacao = f"Redirecionado ({status_code})"
            elif status_code in {401, 403}:
                situacao = f"Protegido ({status_code})"
            elif status_code == 404:
                situacao = "Não encontrado (404)"
            elif status_code == 0:
                situacao = "Sem resposta"
            else:
                situacao = f"HTTP {status_code}"

            return {
                "caminho": caminho,
                "url": alvo_url,
                "categoria": categoria,
                "status_http": status_code,
                "situacao": situacao,
                "acessivel": acessivel,
                "risco": sev_se_exposto if acessivel else "OK",
                "penalidade": pen if acessivel else 0,
                "redirect": redirect_to,
                "latencia_ms": lat_ms,
                "erro": erro_txt,
                "recomendacao": rec,
            }

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(_check_path, it) for it in caminhos_padrao]
            for fut in as_completed(futs):
                resultados.append(fut.result())

        ordem = {c[0]: idx for idx, c in enumerate(caminhos_padrao)}
        resultados.sort(key=lambda r: ordem.get(r["caminho"], 99))

        for r in resultados:
            if r["acessivel"] and r["risco"] in {"Crítica", "Alta", "Média"}:
                penalidade_total += r["penalidade"]
                achados_dir.append({
                    "titulo": f"Diretório/Caminho acessível '{r['caminho']}' em {host} (HTTP {r['status_http']})",
                    "severidade": r["risco"],
                    "categoria": "Diretórios & Exposição Web",
                    "evidencia": f"HEAD {r['url']} -> HTTP {r['status_http']} ({r['latencia_ms']} ms) • {r['categoria']}",
                    "recomendacao": r["recomendacao"],
                })

        return resultados, achados_dir, penalidade_total

    @classmethod
    def auditar_protocolos_e_portas(
        cls, alvo: str, alvo_tipo: str, portas_custom: str | None = None
    ) -> dict[str, Any]:
        """Descobre portas abertas e inspeciona respostas/pacotes de protocolos de forma defensiva."""
        portas = cls._parse_portas_custom(portas_custom)
        alvos_ips: list[tuple[str, str]] = []
        if alvo_tipo == "cidr":
            net = ipaddress.ip_network(alvo, strict=False)
            hosts = [str(h) for h in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
            alvos_ips = [(ip, "") for ip in hosts[:32]]
        else:
            cls._validar_dns_anti_ssrf(alvo)
            try:
                ip_res = socket.gethostbyname(alvo)
                alvos_ips = [(ip_res, alvo)]
            except OSError as exc:
                raise ValueError(f"Não foi possível resolver o host '{alvo}': {exc}") from exc

        descobertos: list[dict[str, Any]] = []
        achados: list[dict[str, Any]] = []
        penalidade = 0

        def _scan_one_host(ip_str: str, host_ref: str) -> dict[str, Any] | None:
            abertas: list[dict[str, Any]] = []
            lat_min = 0
            with ThreadPoolExecutor(max_workers=12) as subpool:
                futs_p = [
                    subpool.submit(cls._inspecionar_protocolo_porta, ip_str, p, host_ref)
                    for p in portas
                ]
                for fp in as_completed(futs_p):
                    info_p = fp.result()
                    if info_p:
                        abertas.append(info_p)
                        if not lat_min or info_p["latencia_ms"] < lat_min:
                            lat_min = info_p["latencia_ms"]
            if not abertas:
                return None
            abertas.sort(key=lambda x: x["porta"])
            hostname = host_ref
            if not hostname:
                try:
                    hostname = socket.gethostbyaddr(ip_str)[0][:120]
                except OSError:
                    hostname = ""
            return {
                "ip": ip_str,
                "hostname": hostname,
                "latencia_ms": lat_min,
                "portas": abertas,
            }

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_scan_one_host, ip_s, h_ref) for ip_s, h_ref in alvos_ips]
            for fut in as_completed(futs):
                res = fut.result()
                if res:
                    descobertos.append(res)

        descobertos.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))
        total_portas = sum(len(h["portas"]) for h in descobertos)

        for host_info in descobertos:
            hn = f" ({host_info['hostname']})" if host_info.get("hostname") else ""
            for p_info in host_info["portas"]:
                sev = p_info["severidade"]
                if sev in {"Crítica", "Alta", "Média"}:
                    penalidade += 20 if sev == "Crítica" else (12 if sev == "Alta" else 5)
                    bn = f" • Resposta: {p_info['banner']}" if p_info.get("banner") else ""
                    achados.append({
                        "titulo": f"Serviço {p_info['servico']} (porta {p_info['porta']}/{p_info['transporte']}) aberta em {host_info['ip']}",
                        "severidade": sev,
                        "categoria": "Portas & Protocolos",
                        "evidencia": f"Host: {host_info['ip']}{hn} • Porta {p_info['transporte']}/{p_info['porta']} • Protocolo: {p_info['protocolo_detectado']} • Latência: {p_info['latencia_ms']} ms • Bytes: {p_info['bytes_recebidos']}{bn}",
                        "recomendacao": p_info["recomendacao"],
                    })

        diretorios_res: list[dict[str, Any]] = []
        if alvo_tipo == "host":
            diretorios_res, ach_dirs, pen_dirs = cls.auditar_diretorios_expostos(f"https://{alvo}", alvo)
            if ach_dirs:
                achados.extend(ach_dirs)
                penalidade += min(35, pen_dirs)

        score = max(0, min(100, 100 - min(85, penalidade)))
        return {
            "score": score,
            "hosts_ativos": len(descobertos),
            "portas_expostas": total_portas,
            "detalhes": {
                "alvo": alvo,
                "portas_verificadas": portas,
                "hosts_verificados": len(alvos_ips),
                "hosts": descobertos,
                "diretorios": diretorios_res,
                "achados": achados,
            },
            "achados_detectados": achados,
        }

    @staticmethod
    def gerar_documento_auditoria(auditoria: dict[str, Any], formato: str = "txt") -> tuple[bytes, str, str]:
        """Gera documento completo (.txt, .md ou .json) com todo o conteúdo encontrado na varredura."""
        fmt = (formato or "txt").strip().lower()
        aud_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(auditoria.get("id") or "auditoria"))
        if fmt == "json":
            return (
                json.dumps(auditoria, ensure_ascii=False, indent=2).encode("utf-8"),
                "application/json; charset=utf-8",
                f"relatorio_{aud_id}.json",
            )

        det = auditoria.get("detalhes") or {}
        achados = auditoria.get("achados") or det.get("achados") or []
        linhas: list[str] = [
            "========================================================================",
            "SYSFIX CIBERSEGURANÇA — RELATÓRIO COMPLETO DE PORTAS, PROTOCOLOS E PACOTES",
            "========================================================================",
            f"ID da Auditoria : {auditoria.get('id', '-')}",
            f"Alvo Auditado   : {auditoria.get('alvo', '-')}",
            f"Modo            : {auditoria.get('tipo', '-')}",
            f"Score           : {auditoria.get('score', 0)}/100",
            f"Hosts Ativos    : {auditoria.get('hosts_ativos', 0)}",
            f"Portas Abertas  : {auditoria.get('portas_expostas', 0)}",
            f"Executado por   : {auditoria.get('executado_por', 'Sistema')}",
            f"Data / Hora     : {auditoria.get('executado_em', '-')}",
            "",
        ]

        if auditoria.get("tipo") == "web_tls":
            tls = det.get("tls") or {}
            linhas.append("--- DNS & HTTP ---")
            linhas.append(f"IPs Resolvidos  : {', '.join(det.get('ips_resolvidos') or []) or '-'}")
            linhas.append(f"HTTP Status     : {det.get('http_status', det.get('http_erro', '-'))} ({det.get('tempo_resposta_ms', 0)} ms)")
            linhas.append(f"URL Final       : {det.get('url_final', det.get('url', '-'))}")
            linhas.append(f"Servidor        : {det.get('servidor') or 'Oculto'}")
            linhas.append("")
            linhas.append("--- CERTIFICADO SSL/TLS ---")
            for k, v in tls.items():
                linhas.append(f"  {k}: {v}")
            linhas.append("")
            linhas.append("--- HEADERS OWASP ---")
            for k, v in (det.get("headers") or {}).items():
                linhas.append(f"  {k}: {v}")
            linhas.append("")
            linhas.append("--- TODOS OS HEADERS HTTP RECEBIDOS ---")
            for k, v in (det.get("todos_headers") or {}).items():
                linhas.append(f"  {k}: {v}")
            linhas.append("")
        else:
            portas_verif = det.get("portas_verificadas") or []
            if portas_verif:
                linhas.append(f"Portas verificadas ({len(portas_verif)}): {', '.join(str(p) for p in portas_verif)}")
                linhas.append("")
            hosts = det.get("hosts") or []
            linhas.append(f"--- HOSTS, PORTAS ABERTAS & CONTEÚDO DOS PROTOCOLOS ({len(hosts)} host(s)) ---")
            if not hosts:
                linhas.append("Nenhum host com porta aberta encontrado na faixa/alvo verificado.")
            for h in hosts:
                hn = f" ({h.get('hostname')})" if h.get("hostname") else ""
                linhas.append("")
                linhas.append(f"HOST: {h.get('ip', '-')}{hn} | Latência mín.: {h.get('latencia_ms', 0)} ms")
                for p in h.get("portas") or []:
                    if not isinstance(p, dict):
                        linhas.append(f"  - Porta {p} aberta")
                        continue
                    linhas.append(
                        f"  [PORTA {p.get('porta')}/{p.get('transporte', 'TCP')}] "
                        f"Serviço: {p.get('servico', '-')} | Protocolo: {p.get('protocolo_detectado', p.get('servico', '-'))} "
                        f"| Criptografia: {p.get('status_criptografia', 'Criptografado' if p.get('criptografado') else 'Texto Claro')} "
                        f"| Risco: {p.get('severidade', '-')} | Latência: {p.get('latencia_ms', 0)} ms "
                        f"| Bytes: {p.get('bytes_recebidos', 0)}"
                    )
                    if p.get("tls_resumo"):
                        linhas.append(f"    TLS/Cifra      : {p.get('tls_resumo')}")
                    if p.get("banner"):
                        linhas.append(f"    Banner/Resumo  : {p.get('banner')}")
                    if p.get("pacote_texto"):
                        linhas.append("    Conteúdo do Pacote / Resposta do Protocolo:")
                        for ln_p in str(p.get("pacote_texto")).splitlines()[:25]:
                            linhas.append(f"      | {ln_p}")
                    if p.get("pacote_hex"):
                        linhas.append(f"    Hex (primeiros bytes): {p.get('pacote_hex')}")
                    if p.get("recomendacao"):
                        linhas.append(f"    Mitigação      : {p.get('recomendacao')}")
            linhas.append("")

        dirs = det.get("diretorios") or []
        if dirs:
            linhas.append(f"--- DIRETÓRIOS & CAMINHOS VERIFICADOS NO DOMÍNIO ({len(dirs)}) ---")
            for d in dirs:
                linhas.append(
                    f"  {d.get('caminho', '-'):26s} | {d.get('situacao', '-'):20s} | Risco: {d.get('risco', 'OK'):11s} | {d.get('categoria', '')}"
                )
            linhas.append("")

        linhas.append(f"--- ACHADOS E VULNERABILIDADES ({len(achados)}) ---")
        if not achados:
            linhas.append("Nenhuma vulnerabilidade crítica ou pendência registrada.")
        for idx, ach in enumerate(achados, start=1):
            linhas.append(f"{idx}. [{ach.get('severidade', 'Média')}] {ach.get('titulo', '-')}")
            if ach.get("evidencia"):
                linhas.append(f"   Evidência   : {ach.get('evidencia')}")
            if ach.get("recomendacao"):
                linhas.append(f"   Recomendação: {ach.get('recomendacao')}")

        texto = "\n".join(linhas) + "\n"
        ext = "md" if fmt == "md" else "txt"
        mime = "text/markdown; charset=utf-8" if ext == "md" else "text/plain; charset=utf-8"
        return texto.encode("utf-8"), mime, f"relatorio_portas_protocolos_{aud_id}.{ext}"

    @staticmethod
    def gerar_script_coletor_local(formato: str, escopo: list[str]) -> tuple[bytes, str, str]:
        escopo_str = ", ".join(escopo) if escopo else "192.168.1.0/24"
        fmt = (formato or "ps1").strip().lower()
        if fmt == "ps1":
            conteudo = (
                "# SysFix Security Collector (Somente-Leitura / LAN Local)\n"
                f"# Escopo autorizado: {escopo_str}\n"
                "param([string]$Subrede = '192.168.1')\n"
                "$portas = @(22, 23, 80, 443, 445, 554, 1883, 3389, 8080, 8291)\n"
                "$hosts = @()\n"
                "1..254 | ForEach-Object {\n"
                "  $ip = \"$Subrede.$_\"\n"
                "  $abertas = @()\n"
                "  foreach ($p in $portas) {\n"
                "    $c = New-Object System.Net.Sockets.TcpClient\n"
                "    $ar = $c.BeginConnect($ip, $p, $null, $null)\n"
                "    if ($ar.AsyncWaitHandle.WaitOne(180, $false) -and $c.Connected) {\n"
                "      $abertas += @{ porta = $p }\n"
                "    }\n"
                "    $c.Close()\n"
                "  }\n"
                "  if ($abertas.Count -gt 0) { $hosts += @{ ip = $ip; portas = $abertas } }\n"
                "}\n"
                "$out = @{ tipo = 'rede_privada'; alvo = \"$Subrede.0/24\"; hosts = $hosts; gerado_em = (Get-Date -Format o) }\n"
                "$out | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 'auditoria_sysfix_lan.json'\n"
                "Write-Host 'Relatorio salvo em auditoria_sysfix_lan.json'\n"
            ).encode("utf-8")
            return conteudo, "text/plain; charset=utf-8", "sysfix_coletor_lan.ps1"

        if fmt == "py":
            conteudo = (
                "#!/usr/bin/env python3\n"
                f"# SysFix Security Collector (Somente-Leitura) - Escopo: {escopo_str}\n"
                "import ipaddress, json, socket, sys\n"
                "from datetime import datetime, timezone\n"
                "cidr = sys.argv[1] if len(sys.argv) > 1 else '192.168.1.0/24'\n"
                "portas = [22, 23, 80, 443, 445, 554, 1883, 3389, 8080, 8291, 8443]\n"
                "hosts = []\n"
                "for ip in ipaddress.ip_network(cidr, strict=False).hosts():\n"
                "    abertas = []\n"
                "    for p in portas:\n"
                "        with socket.socket() as s:\n"
                "            s.settimeout(0.2)\n"
                "            if s.connect_ex((str(ip), p)) == 0:\n"
                "                abertas.append({'porta': p})\n"
                "    if abertas:\n"
                "        hosts.append({'ip': str(ip), 'portas': abertas})\n"
                "payload = {'tipo': 'rede_privada', 'alvo': cidr, 'hosts': hosts, 'gerado_em': datetime.now(timezone.utc).isoformat()}\n"
                "with open('auditoria_sysfix_lan.json', 'w', encoding='utf-8') as f:\n"
                "    json.dump(payload, f, indent=2)\n"
                "print('Concluido: auditoria_sysfix_lan.json')\n"
            ).encode("utf-8")
            return conteudo, "text/x-python; charset=utf-8", "sysfix_coletor_lan.py"

        raise ValueError("Formato de coletor inválido. Use 'ps1' ou 'py'.")


class AutomationCyberService:
    """Serviços multi-tenant dos setores Automação (CFTV/Infra/IoT/Alarmes) e Cibersegurança."""

    def __init__(self, store=None):
        self._store = store

    @property
    def store(self):
        return self._store if self._store is not None else get_security_ops_store()

    # ==================================================================
    # SETOR 1: AUTOMAÇÃO (CÂMERAS, INFRAESTRUTURA, IOT & ALARMES)
    # ==================================================================

    def listar_automacao(self, tenant_id: str, pilar: str | None = None) -> list[dict]:
        itens = self.store.list_items("automacao_ativos", tenant_id)
        if pilar:
            p_norm = SecurityValidator.sanitizar_texto(pilar).lower()
            itens = [i for i in itens if str(i.get("pilar") or "").lower() == p_norm]
        return sorted(itens, key=lambda i: (str(i.get("pilar") or ""), str(i.get("nome") or "").lower()))

    def resumo_automacao(self, tenant_id: str) -> dict[str, Any]:
        ativos = self.listar_automacao(tenant_id)
        por_pilar = {k: 0 for k in AUTOMACAO_PILARES}
        conformes = 0
        alertas = 0
        criticos = 0
        for item in ativos:
            p = item.get("pilar")
            if p in por_pilar:
                por_pilar[p] += 1
            st = item.get("status_auditoria") or "Alerta"
            if st == "Conforme":
                conformes += 1
            elif st == "Crítico":
                criticos += 1
            else:
                alertas += 1
        total = len(ativos)
        taxa = round((conformes / total) * 100, 1) if total > 0 else 100.0
        return {
            "total_ativos": total,
            "conformes": conformes,
            "alertas": alertas,
            "criticos": criticos,
            "taxa_conformidade_percent": taxa,
            "por_pilar": por_pilar,
        }

    def criar_ativo_automacao(self, tenant_id: str, payload: dict, actor: str = "") -> dict:
        pilar = SecurityValidator.sanitizar_texto(payload.get("pilar")).lower()
        if pilar not in AUTOMACAO_PILARES:
            raise ValueError("Pilar de automação inválido. Use: cameras, infraestrutura, iot ou alarmes.")
        nome = SecurityValidator.sanitizar_texto(payload.get("nome"))
        if not nome:
            raise ValueError("Informe o nome ou identificação do dispositivo/ativo.")

        checks = {
            "senha_padrao_alterada": bool(payload.get("senha_padrao_alterada")),
            "firmware_atualizado": bool(payload.get("firmware_atualizado")),
            "rede_segmentada": bool(payload.get("rede_segmentada")),
            "energia_backup_ok": bool(payload.get("energia_backup_ok")),
            "monitoramento_ativo": bool(payload.get("monitoramento_ativo")),
        }
        status_manual = SecurityValidator.sanitizar_texto(payload.get("status_auditoria"))
        status_final = _calcular_status_automacao(checks, status_manual)
        agora = _now_iso()
        item = {
            "id": f"aut_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "pilar": pilar,
            "nome": nome[:140],
            "subtipo": SecurityValidator.sanitizar_texto(payload.get("subtipo"))[:80],
            "localizacao": SecurityValidator.sanitizar_texto(payload.get("localizacao"))[:120],
            "ip_mac": SecurityValidator.sanitizar_texto(payload.get("ip_mac"))[:100],
            "vlan": SecurityValidator.sanitizar_texto(payload.get("vlan"))[:40],
            "fabricante_modelo": SecurityValidator.sanitizar_texto(payload.get("fabricante_modelo"))[:100],
            "firmware": SecurityValidator.sanitizar_texto(payload.get("firmware"))[:60],
            "checks": checks,
            "status_auditoria": status_final,
            "observacoes": SecurityValidator.sanitizar_texto(payload.get("observacoes"))[:500],
            "ultima_auditoria": SecurityValidator.validar_data(payload.get("ultima_auditoria")) if payload.get("ultima_auditoria") else agora[:10],
            "auditado_por": SecurityValidator.sanitizar_texto(actor) or "Sistema",
            "criado_em": agora,
            "atualizado_em": agora,
        }
        return self.store.upsert_item("automacao_ativos", item, tenant_id)

    def atualizar_ativo_automacao(
        self, tenant_id: str, item_id: str, payload: dict, actor: str = ""
    ) -> dict | None:
        existente = self.store.get_item("automacao_ativos", item_id, tenant_id)
        if not existente:
            return None
        checks = dict(existente.get("checks") or {})
        for c_key in (
            "senha_padrao_alterada",
            "firmware_atualizado",
            "rede_segmentada",
            "energia_backup_ok",
            "monitoramento_ativo",
        ):
            if c_key in payload and payload[c_key] is not None:
                checks[c_key] = bool(payload[c_key])

        status_manual = SecurityValidator.sanitizar_texto(payload.get("status_auditoria"))
        updates: dict[str, Any] = {
            "checks": checks,
            "status_auditoria": _calcular_status_automacao(checks, status_manual or None),
            "atualizado_em": _now_iso(),
            "auditado_por": SecurityValidator.sanitizar_texto(actor) or existente.get("auditado_por", ""),
        }
        for campo, limite in (
            ("nome", 140),
            ("subtipo", 80),
            ("localizacao", 120),
            ("ip_mac", 100),
            ("vlan", 40),
            ("fabricante_modelo", 100),
            ("firmware", 60),
            ("observacoes", 500),
        ):
            if campo in payload and payload[campo] is not None:
                val = SecurityValidator.sanitizar_texto(payload[campo])[:limite]
                if campo == "nome" and not val:
                    raise ValueError("O nome do ativo não pode ficar vazio.")
                updates[campo] = val
        return self.store.update_item("automacao_ativos", item_id, updates, tenant_id)

    def excluir_ativo_automacao(self, tenant_id: str, item_id: str) -> bool:
        return self.store.delete_item("automacao_ativos", item_id, tenant_id)

    # ==================================================================
    # SETOR 2: CIBERSEGURANÇA (AUDITORIAS, ACHADOS, CHECKLISTS & KB)
    # ==================================================================

    def listar_auditorias(self, tenant_id: str) -> list[dict]:
        rows = self.store.list_items("cyber_auditorias", tenant_id)
        return sorted(rows, key=lambda r: str(r.get("executado_em") or ""), reverse=True)

    def obter_auditoria(self, tenant_id: str, auditoria_id: str) -> dict | None:
        return self.store.get_item("cyber_auditorias", auditoria_id, tenant_id)

    def executar_auditoria_rede(
        self,
        tenant: dict,
        alvo: str,
        tipo_auditoria: str = "web_tls",
        registrar_achados: bool = True,
        actor: str = "",
        user_uid: str = "",
        user_email: str = "",
        is_admin: bool = False,
        portas_custom: str = "",
    ) -> dict[str, Any]:
        gov = tenant.get("cyber_governanca") or {}
        if not gov.get("permitir_auditoria_rede"):
            raise PermissionError(
                "Auditoria de rede bloqueada: o gestor precisa habilitar a autorização de tarefas na aba Gov-Key."
            )
        verificar_operador_autorizado_govkey(
            tenant, user_uid=user_uid, user_email=user_email, is_admin=is_admin
        )

        tipo_norm = SecurityValidator.sanitizar_texto(tipo_auditoria).lower() or "web_tls"
        if tipo_norm not in {"web_tls", "rede_privada", "protocolos_pacotes"}:
            raise ValueError("Tipo de auditoria inválido. Use 'web_tls', 'rede_privada' ou 'protocolos_pacotes'.")

        escopo = list(gov.get("escopo_autorizado") or [])
        alvo_norm, alvo_subtipo = NetworkAuditEngine.validar_alvo_autorizado(alvo, tipo_norm, escopo)

        if tipo_norm == "web_tls":
            resultado = NetworkAuditEngine.auditar_web_tls(alvo_norm, urllib.parse.urlparse(alvo_norm).hostname or alvo_norm)
        elif tipo_norm == "protocolos_pacotes":
            resultado = NetworkAuditEngine.auditar_protocolos_e_portas(
                alvo_norm, alvo_subtipo, portas_custom=portas_custom
            )
        else:
            resultado = NetworkAuditEngine.auditar_rede_privada(alvo_norm)

        agora = _now_iso()
        auditoria = {
            "id": f"aud_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant["id"],
            "tipo": tipo_norm,
            "alvo": alvo_norm,
            "origem": "execucao_remota_autorizada",
            "score": resultado["score"],
            "hosts_ativos": resultado["hosts_ativos"],
            "portas_expostas": resultado["portas_expostas"],
            "achados_count": len(resultado["achados_detectados"]),
            "achados": resultado["achados_detectados"],
            "detalhes": resultado["detalhes"],
            "executado_por": SecurityValidator.sanitizar_texto(actor) or "Sistema",
            "executado_em": agora,
        }
        salva = self.store.upsert_item("cyber_auditorias", auditoria, tenant["id"])

        achados_criados = 0
        if registrar_achados:
            for item in resultado["achados_detectados"][:25]:
                self.criar_achado(
                    tenant["id"],
                    {
                        "titulo": item["titulo"],
                        "severidade": item["severidade"],
                        "categoria": item["categoria"],
                        "alvo": alvo_norm,
                        "status": "Aberto",
                        "evidencia": item.get("evidencia", ""),
                        "origem": f"Byte-Scanner ({tipo_norm})",
                        "recomendacao": item["recomendacao"],
                        "auditoria_id": salva["id"],
                    },
                    actor=actor,
                )
                achados_criados += 1

        return {"auditoria": salva, "achados_criados": achados_criados}

    def importar_auditoria_json(
        self, tenant_id: str, payload: dict, actor: str = ""
    ) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Payload JSON de auditoria inválido.")
        hosts = payload.get("hosts")
        if not isinstance(hosts, list):
            raise ValueError("O JSON importado precisa conter a lista 'hosts'.")
        alvo = SecurityValidator.sanitizar_texto(payload.get("alvo")) or "LAN Local"

        total_portas = 0
        achados_detectados: list[dict[str, Any]] = []
        penalidade = 0
        for h in hosts[:254]:
            if not isinstance(h, dict):
                continue
            ip_str = SecurityValidator.sanitizar_texto(h.get("ip")) or "Host"
            for p_obj in h.get("portas") or []:
                porta = int(p_obj.get("porta") if isinstance(p_obj, dict) else p_obj)
                total_portas += 1
                info = _PORTAS_AUDITORIA_DEFENSIVA.get(porta)
                if info:
                    servico, sev, rec = info
                    if sev in {"Crítica", "Alta", "Média"}:
                        penalidade += 18 if sev == "Crítica" else (10 if sev == "Alta" else 4)
                        achados_detectados.append({
                            "titulo": f"Serviço {servico} (porta {porta}) em {ip_str}",
                            "severidade": sev,
                            "categoria": "Coletor LAN Local",
                            "recomendacao": rec,
                        })

        score = max(0, min(100, 100 - min(85, penalidade)))
        agora = _now_iso()
        auditoria = {
            "id": f"aud_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "tipo": "coletor_lan_json",
            "alvo": alvo,
            "origem": "coletor_local_importado",
            "score": score,
            "hosts_ativos": len(hosts),
            "portas_expostas": total_portas,
            "achados_count": len(achados_detectados),
            "achados": achados_detectados,
            "detalhes": {"hosts": hosts[:100], "achados": achados_detectados},
            "executado_por": SecurityValidator.sanitizar_texto(actor) or "Sistema",
            "executado_em": agora,
        }
        salva = self.store.upsert_item("cyber_auditorias", auditoria, tenant_id)
        for item in achados_detectados[:30]:
            self.criar_achado(
                tenant_id,
                {
                    **item,
                    "alvo": alvo,
                    "status": "Aberto",
                    "auditoria_id": salva["id"],
                },
                actor=actor,
            )
        return {"auditoria": salva, "achados_criados": len(achados_detectados[:30])}

    def listar_achados(self, tenant_id: str) -> list[dict]:
        sev_order = {s: idx for idx, s in enumerate(CYBER_SEVERIDADES)}
        rows = self.store.list_items("cyber_achados", tenant_id)
        ordenados = sorted(
            rows,
            key=lambda r: (
                1 if r.get("status") == "Resolvido" else 0,
                sev_order.get(r.get("severidade"), 99),
                str(r.get("criado_em") or ""),
            ),
        )
        return [_enriquecer_achado_patchbot(r) for r in ordenados]

    def criar_achado(self, tenant_id: str, payload: dict, actor: str = "") -> dict:
        titulo = SecurityValidator.sanitizar_texto(payload.get("titulo"))
        if not titulo:
            raise ValueError("Informe o título do achado ou vulnerabilidade.")
        sev = SecurityValidator.sanitizar_texto(payload.get("severidade"))
        if sev not in CYBER_SEVERIDADES:
            sev = "Média"
        st = SecurityValidator.sanitizar_texto(payload.get("status"))
        if st not in CYBER_ACHADO_STATUS:
            st = "Aberto"
        cvss_val = None
        if payload.get("cvss_score") not in (None, ""):
            try:
                cvss_val = round(max(0.0, min(10.0, float(payload.get("cvss_score")))), 1)
            except (TypeError, ValueError):
                cvss_val = None
        agora = _now_iso()
        item = {
            "id": f"ach_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "titulo": titulo[:180],
            "severidade": sev,
            "categoria": SecurityValidator.sanitizar_texto(payload.get("categoria"))[:80] or "Geral",
            "alvo": SecurityValidator.sanitizar_texto(payload.get("alvo"))[:120],
            "status": st,
            "recomendacao": SecurityValidator.sanitizar_texto(payload.get("recomendacao"))[:600],
            "cve_cwe": SecurityValidator.sanitizar_texto(payload.get("cve_cwe"))[:100],
            "cvss_score": cvss_val,
            "evidencia": SecurityValidator.sanitizar_texto(payload.get("evidencia"))[:800],
            "impacto": SecurityValidator.sanitizar_texto(payload.get("impacto"))[:500],
            "responsavel": SecurityValidator.sanitizar_texto(payload.get("responsavel"))[:80],
            "prazo_sla": SecurityValidator.sanitizar_texto(payload.get("prazo_sla"))[:40],
            "notas_remediacao": SecurityValidator.sanitizar_texto(payload.get("notas_remediacao"))[:800],
            "origem": SecurityValidator.sanitizar_texto(payload.get("origem"))[:80],
            "auditoria_id": SecurityValidator.sanitizar_texto(payload.get("auditoria_id"))[:40],
            "criado_por": SecurityValidator.sanitizar_texto(actor) or "Sistema",
            "criado_em": agora,
            "atualizado_em": agora,
        }
        salvo = self.store.upsert_item("cyber_achados", item, tenant_id)
        return _enriquecer_achado_patchbot(salvo)

    def atualizar_achado(self, tenant_id: str, item_id: str, payload: dict) -> dict | None:
        existente = self.store.get_item("cyber_achados", item_id, tenant_id)
        if not existente:
            return None
        updates: dict[str, Any] = {"atualizado_em": _now_iso()}
        if "status" in payload and payload["status"] is not None:
            st = SecurityValidator.sanitizar_texto(payload["status"])
            if st not in CYBER_ACHADO_STATUS:
                raise ValueError("Status de achado inválido.")
            updates["status"] = st
        if "severidade" in payload and payload["severidade"] is not None:
            sev = SecurityValidator.sanitizar_texto(payload["severidade"])
            if sev not in CYBER_SEVERIDADES:
                raise ValueError("Severidade inválida.")
            updates["severidade"] = sev
        if "cvss_score" in payload and payload["cvss_score"] not in (None, ""):
            try:
                updates["cvss_score"] = round(max(0.0, min(10.0, float(payload["cvss_score"]))), 1)
            except (TypeError, ValueError):
                pass
        for campo, limite in (
            ("recomendacao", 600),
            ("cve_cwe", 100),
            ("evidencia", 800),
            ("impacto", 500),
            ("responsavel", 80),
            ("prazo_sla", 40),
            ("notas_remediacao", 800),
        ):
            if campo in payload and payload[campo] is not None:
                updates[campo] = SecurityValidator.sanitizar_texto(payload[campo])[:limite]
        atualizado = self.store.update_item("cyber_achados", item_id, updates, tenant_id)
        return _enriquecer_achado_patchbot(atualizado) if atualizado else None

    def excluir_achado(self, tenant_id: str, item_id: str) -> bool:
        return self.store.delete_item("cyber_achados", item_id, tenant_id)

    def obter_checklist_cyber(self, tenant_id: str) -> list[dict]:
        salvos = self.store.list_items("cyber_checklists", tenant_id)
        if salvos:
            doc = next((s for s in salvos if s.get("id") == "principal"), salvos[0])
            itens = doc.get("itens")
            if isinstance(itens, list) and itens:
                return itens
        return [dict(item) for item in CYBER_COMPLIANCE_TEMPLATE]

    def salvar_checklist_cyber(
        self, tenant_id: str, itens: list[dict], actor: str = ""
    ) -> list[dict]:
        if not isinstance(itens, list) or not itens:
            raise ValueError("Informe uma lista válida de controles de conformidade.")
        limpos: list[dict] = []
        valid_status = {"Conforme", "Parcial", "Pendente", "Não Aplicável"}
        for idx, entry in enumerate(itens[:40], start=1):
            if not isinstance(entry, dict):
                continue
            controle = SecurityValidator.sanitizar_texto(entry.get("controle"))
            if not controle:
                continue
            st = SecurityValidator.sanitizar_texto(entry.get("status"))
            if st not in valid_status:
                st = "Pendente"
            limpos.append({
                "id": SecurityValidator.sanitizar_texto(entry.get("id")) or f"chk_{idx}",
                "framework": SecurityValidator.sanitizar_texto(entry.get("framework")) or "CIS v8",
                "controle": controle[:220],
                "status": st,
                "responsavel": SecurityValidator.sanitizar_texto(entry.get("responsavel"))[:80],
            })
        if not limpos:
            raise ValueError("Nenhum item válido no checklist de cibersegurança.")
        self.store.upsert_item(
            "cyber_checklists",
            {
                "id": "principal",
                "tenant_id": tenant_id,
                "itens": limpos,
                "atualizado_por": SecurityValidator.sanitizar_texto(actor),
                "atualizado_em": _now_iso(),
            },
            tenant_id,
        )
        return limpos

    def listar_conhecimento(self, tenant_id: str, busca: str = "") -> list[dict]:
        custom = self.store.list_items("cyber_kb", tenant_id)
        todos = [{**item, "padrao_sistema": True} for item in CYBER_KNOWLEDGE_BASE] + [
            {**item, "padrao_sistema": False} for item in custom
        ]
        termo = (busca or "").strip().lower()
        if termo:
            todos = [
                art
                for art in todos
                if termo in str(art.get("titulo") or "").lower()
                or termo in str(art.get("categoria") or "").lower()
                or termo in str(art.get("resumo") or "").lower()
                or termo in str(art.get("conteudo") or "").lower()
                or any(termo in str(t).lower() for t in (art.get("tags") or []))
            ]
        return todos

    def criar_artigo_conhecimento(
        self, tenant_id: str, payload: dict, actor: str = ""
    ) -> dict:
        titulo = SecurityValidator.sanitizar_texto(payload.get("titulo"))
        conteudo = str(payload.get("conteudo") or "").strip()
        if not titulo or not conteudo:
            raise ValueError("Informe título e conteúdo do guia/playbook.")
        tags_raw = payload.get("tags")
        if isinstance(tags_raw, str):
            tags = [SecurityValidator.sanitizar_texto(t) for t in tags_raw.split(",") if SecurityValidator.sanitizar_texto(t)]
        elif isinstance(tags_raw, list):
            tags = [SecurityValidator.sanitizar_texto(t) for t in tags_raw if SecurityValidator.sanitizar_texto(t)]
        else:
            tags = []
        agora = _now_iso()
        artigo = {
            "id": f"kb_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "categoria": SecurityValidator.sanitizar_texto(payload.get("categoria"))[:60] or "Playbook Interno",
            "nivel": SecurityValidator.sanitizar_texto(payload.get("nivel"))[:30] or "Operacional",
            "atualizado_em": agora[:7],
            "titulo": titulo[:160],
            "resumo": SecurityValidator.sanitizar_texto(payload.get("resumo"))[:240] or titulo[:160],
            "conteudo": conteudo[:6000],
            "tags": tags[:10],
            "criado_por": SecurityValidator.sanitizar_texto(actor) or "Equipe",
        }
        return self.store.upsert_item("cyber_kb", artigo, tenant_id)

    def excluir_artigo_conhecimento(self, tenant_id: str, item_id: str) -> bool:
        return self.store.delete_item("cyber_kb", item_id, tenant_id)

    def resumo_cyber(self, tenant: dict) -> dict[str, Any]:
        tenant_id = tenant["id"]
        auditorias = self.listar_auditorias(tenant_id)
        achados = self.listar_achados(tenant_id)
        checklist = self.obter_checklist_cyber(tenant_id)

        abertos = [a for a in achados if a.get("status") in {"Aberto", "Em Mitigação"}]
        criticos_abertos = sum(1 for a in abertos if a.get("severidade") == "Crítica")
        altos_abertos = sum(1 for a in abertos if a.get("severidade") == "Alta")

        total_chk = len(checklist)
        conformes_chk = sum(1 for c in checklist if c.get("status") == "Conforme")
        parciais_chk = sum(1 for c in checklist if c.get("status") == "Parcial")
        maturidade_chk = (
            round(((conformes_chk + 0.5 * parciais_chk) / total_chk) * 100, 1)
            if total_chk > 0
            else 0.0
        )
        penalidade_achados = min(45, criticos_abertos * 15 + altos_abertos * 7)
        score_maturidade = max(0, round(maturidade_chk - penalidade_achados, 1))

        return {
            "maturidade_percent": score_maturidade,
            "total_auditorias": len(auditorias),
            "achados_abertos": len(abertos),
            "achados_criticos": criticos_abertos,
            "checklist_conformes": conformes_chk,
            "checklist_total": total_chk,
            "total_automacoes": len(self.listar_automacoes_defesa(tenant_id)),
            "governanca": tenant.get("cyber_governanca") or {
                "permitir_auditoria_rede": False,
                "usuarios_autorizados": [],
                "restringir_usuarios": False,
                "escopo_autorizado": [],
                "observacao_termo": "",
                "autorizado_por": "",
                "autorizado_em": "",
            },
            "ultimas_auditorias": auditorias[:5],
        }

    # ==================================================================
    # WIKI-CORE: NOTÍCIAS REAIS EXTERNAS SEPARADAS DOS PLAYBOOKS INTERNOS
    # ==================================================================

    def listar_wiki_separado(
        self, tenant_id: str, busca: str = "", atualizar_noticias: bool = False
    ) -> dict[str, Any]:
        internos_raw = self.store.list_items("cyber_kb", tenant_id)
        internos = sorted(
            [{**item, "padrao_sistema": False, "origem_tipo": "interno"} for item in internos_raw],
            key=lambda x: str(x.get("atualizado_em") or ""),
            reverse=True,
        )
        guias_base = [
            {**item, "padrao_sistema": True, "origem_tipo": "referencia"}
            for item in CYBER_KNOWLEDGE_BASE
        ]
        noticias_bundle = CyberNewsFeedService.obter_noticias(forcar=atualizar_noticias)
        noticias = list(noticias_bundle.get("itens") or [])

        termo = (busca or "").strip().lower()
        if termo:
            def _match_doc(art: dict) -> bool:
                return (
                    termo in str(art.get("titulo") or "").lower()
                    or termo in str(art.get("categoria") or "").lower()
                    or termo in str(art.get("resumo") or "").lower()
                    or termo in str(art.get("conteudo") or "").lower()
                    or any(termo in str(t).lower() for t in (art.get("tags") or []))
                )

            internos = [a for a in internos if _match_doc(a)]
            guias_base = [a for a in guias_base if _match_doc(a)]
            noticias = [
                n
                for n in noticias
                if termo in str(n.get("titulo") or "").lower()
                or termo in str(n.get("resumo") or "").lower()
                or termo in str(n.get("fonte") or "").lower()
                or termo in str(n.get("categoria") or "").lower()
            ]

        return {
            "noticias_mundo_cyber": {
                "ao_vivo": bool(noticias_bundle.get("ao_vivo")),
                "atualizado_em": noticias_bundle.get("atualizado_em", ""),
                "fontes_ativas": noticias_bundle.get("fontes_ativas", []),
                "itens": noticias,
            },
            "publicados_internos": internos,
            "guias_referencia": guias_base,
        }

    # ==================================================================
    # LABORATÓRIO DIDÁTICO ATAQUE × DEFESA (SIMULAÇÃO PURPLE-TEAM SEGURA)
    # ==================================================================

    def listar_cenarios_didaticos(self) -> list[dict[str, Any]]:
        return [dict(c) for c in CYBER_DIDACTIC_SCENARIOS]

    def simular_cenario_didatico(
        self,
        tenant: dict,
        cenario_id: str,
        users_list: list[dict] | None = None,
        registrar_plano: bool = False,
        actor: str = "",
    ) -> dict[str, Any]:
        cenario = next((c for c in CYBER_DIDACTIC_SCENARIOS if c["id"] == cenario_id), None)
        if not cenario:
            raise ValueError("Cenário didático não encontrado.")

        tid = tenant["id"]
        achados = self.listar_achados(tid)
        abertos = [a for a in achados if a.get("status") in {"Aberto", "Em Mitigação"}]
        checklist = {c.get("id"): c.get("status") for c in self.obter_checklist_cyber(tid)}
        ativos_aut = self.listar_automacao(tid)
        usuarios = users_list or []

        verificacoes: list[dict[str, Any]] = []
        falhas_detectadas: list[dict[str, str]] = []

        if cenario_id == "ransomware_smb_rdp":
            portas_crit = [
                a for a in abertos
                if any(k in str(a.get("titulo") or "").lower() for k in ("445", "smb", "3389", "rdp", "telnet"))
            ]
            verificacoes.append({
                "item": "Exposição de portas críticas (SMB 445 / RDP 3389 / Telnet 23)",
                "ok": len(portas_crit) == 0,
                "detalhe": "Nenhuma porta crítica aberta registrada." if not portas_crit else f"{len(portas_crit)} alerta(s) aberto(s) na fila.",
            })
            bkp_ok = checklist.get("chk_backup") == "Conforme"
            verificacoes.append({
                "item": "Backup imutável/offline 3-2-1-1-0 validado no checklist CIS",
                "ok": bkp_ok,
                "detalhe": "Controle de backup marcado como Conforme." if bkp_ok else "Backup 3-2-1-1-0 ainda não está Conforme.",
            })
            if not bkp_ok:
                falhas_detectadas.append({
                    "titulo": "[Simulação Ransomware] Backup 3-2-1-1-0 pendente de validação",
                    "severidade": "Crítica",
                    "categoria": "Defesa Anti-Ransomware",
                    "recomendacao": "Configurar cópia offline/imutável e testar restauração mensalmente.",
                })

        elif cenario_id == "bruteforce_credenciais":
            total_u = len(usuarios)
            sem_mfa = [u for u in usuarios if u.get("ativo", True) and not u.get("mfa_enabled")]
            mfa_pol = bool(tenant.get("exigir_mfa_equipe")) or checklist.get("chk_mfa") == "Conforme"
            verificacoes.append({
                "item": "Política de 2FA (TOTP) habilitada na empresa",
                "ok": mfa_pol,
                "detalhe": "Política 2FA ativa." if mfa_pol else "Recomendação/exigência de 2FA desmarcada nas configurações.",
            })
            verificacoes.append({
                "item": "Colaboradores ativos com 2FA configurado",
                "ok": total_u > 0 and len(sem_mfa) == 0,
                "detalhe": f"{total_u - len(sem_mfa)}/{total_u} usuários com 2FA ativo." if total_u else "Verifique em Gestão de Equipe.",
            })
            if sem_mfa or not mfa_pol:
                falhas_detectadas.append({
                    "titulo": f"[Simulação Credenciais] {len(sem_mfa)} conta(s) sem segundo fator 2FA ativo",
                    "severidade": "Alta",
                    "categoria": "Identidade & Acesso (IAM)",
                    "recomendacao": "Exigir 2FA TOTP para toda a equipe e revisar senhas provisórias.",
                })

        elif cenario_id == "iot_cftv_botnet":
            inseguros = [
                a for a in ativos_aut
                if not (a.get("checks") or {}).get("senha_padrao_alterada")
                or not (a.get("checks") or {}).get("rede_segmentada")
            ]
            verificacoes.append({
                "item": "Inventário de Câmeras, NVR, Alarmes e IoT auditado",
                "ok": len(ativos_aut) > 0 and len(inseguros) == 0,
                "detalhe": (
                    f"{len(ativos_aut)} dispositivos auditados sem senha padrão/VLAN exposta."
                    if ativos_aut and not inseguros
                    else (f"{len(inseguros)} dispositivo(s) com senha padrão ou sem VLAN isolada!" if ativos_aut else "Nenhum dispositivo CFTV/IoT cadastrado ainda.")
                ),
            })
            if inseguros:
                falhas_detectadas.append({
                    "titulo": f"[Simulação IoT/CFTV] {len(inseguros)} equipamento(s) com risco de invasão RTSP/UPnP",
                    "severidade": "Alta",
                    "categoria": "Automação & CFTV",
                    "recomendacao": "Trocar senhas de fábrica, desativar UPnP e isolar CFTV/IoT em VLAN dedicada.",
                })

        elif cenario_id == "owasp_web_headers":
            tls_ok = checklist.get("chk_tls_headers") == "Conforme"
            ach_web = [a for a in abertos if "owasp" in str(a.get("categoria") or "").lower() or "tls" in str(a.get("categoria") or "").lower()]
            verificacoes.append({
                "item": "Cabeçalhos HTTP defensivos (HSTS, CSP, X-Frame-Options) e TLS 1.3",
                "ok": tls_ok and len(ach_web) == 0,
                "detalhe": "Sem falhas TLS/Headers pendentes." if (tls_ok and not ach_web) else f"{len(ach_web)} achado(s) web aberto(s) / controle OWASP pendente.",
            })
            if not tls_ok or ach_web:
                falhas_detectadas.append({
                    "titulo": "[Simulação Web OWASP] Revisar headers HSTS/CSP e renovação TLS nos portais",
                    "severidade": "Média",
                    "categoria": "Headers Web / OWASP",
                    "recomendacao": "Executar Byte-Scanner no modo Web/TLS nos domínios oficiais e ativar HSTS/CSP.",
                })

        else:
            vlan_ok = checklist.get("chk_vlan_iot") == "Conforme"
            logs_ok = checklist.get("chk_logs_cgnat") == "Conforme"
            verificacoes.append({
                "item": "Segmentação de rede (VLANs) e logs sincronizados (NTP/Syslog)",
                "ok": vlan_ok and logs_ok,
                "detalhe": "Controles de segmentação e logs em conformidade." if (vlan_ok and logs_ok) else "Controles de VLAN ou Logs ainda pendentes no CIS/NIST.",
            })
            if not (vlan_ok and logs_ok):
                falhas_detectadas.append({
                    "titulo": f"[Simulação {cenario['nome']}] Reforçar proteção de rede/domínio",
                    "severidade": "Média",
                    "categoria": cenario["categoria"],
                    "recomendacao": cenario["passo_a_passo_mitigacao"][0],
                })

        criados = 0
        if registrar_plano and falhas_detectadas:
            for f in falhas_detectadas:
                self.criar_achado(
                    tid,
                    {
                        "titulo": f["titulo"],
                        "severidade": f["severidade"],
                        "categoria": f["categoria"],
                        "alvo": "Ambiente da Empresa",
                        "status": "Aberto",
                        "recomendacao": f["recomendacao"],
                    },
                    actor=actor,
                )
                criados += 1

        total_v = max(1, len(verificacoes))
        ok_v = sum(1 for v in verificacoes if v["ok"])
        nivel_defesa = round((ok_v / total_v) * 100)
        return {
            "cenario": cenario,
            "nivel_defesa_percent": nivel_defesa,
            "verificacoes": verificacoes,
            "falhas_detectadas": falhas_detectadas,
            "achados_gerados": criados,
        }

    def simular_alvo_purple(
        self,
        tenant: dict,
        alvo: str,
        cenario_id: str = "owasp_web_headers",
        registrar_plano: bool = False,
        actor: str = "",
        user_uid: str = "",
        user_email: str = "",
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Executa simulação defensiva Purple-Team (somente-leitura, sem exploração ofensiva) em um alvo autorizado."""
        gov = tenant.get("cyber_governanca") or {}
        if not gov.get("permitir_auditoria_rede"):
            raise PermissionError(
                "Simulação de alvo bloqueada: o gestor precisa ativar a chave geral na aba Gov-Key."
            )
        verificar_operador_autorizado_govkey(
            tenant, user_uid=user_uid, user_email=user_email, is_admin=is_admin
        )
        cenario = next((c for c in CYBER_DIDACTIC_SCENARIOS if c["id"] == cenario_id), CYBER_DIDACTIC_SCENARIOS[0])
        alvo_limpo = SecurityValidator.sanitizar_texto(alvo)
        if not alvo_limpo:
            raise ValueError("Informe um domínio (ex: suaempresa.com.br) ou IP/CIDR privado autorizado.")

        escopo = list(gov.get("escopo_autorizado") or [])
        timeline: list[dict[str, Any]] = []
        t_start = time.monotonic()

        def _add_step(fase: str, titulo: str, status: str, detalhe: str) -> None:
            timeline.append({
                "fase": fase,
                "titulo": titulo,
                "status": status,
                "detalhe": detalhe,
                "tempo_ms": max(1, int((time.monotonic() - t_start) * 1000)),
            })

        _add_step(
            "Fase 1 • Governança",
            "Validação Gov-Key & Proteção Anti-SSRF",
            "ok",
            f"Operador autorizado. Cenário Purple-Team selecionado: {cenario['nome']} (modo defensivo somente-leitura).",
        )

        # Detecta se é IP/CIDR privado ou Domínio Web
        eh_cidr = False
        try:
            ipaddress.ip_network(alvo_limpo, strict=False)
            eh_cidr = True
        except ValueError:
            eh_cidr = False

        if eh_cidr:
            alvo_norm, sub_t = NetworkAuditEngine.validar_alvo_autorizado(alvo_limpo, "protocolos_pacotes", escopo)
            _add_step("Fase 2 • Reconhecimento Defensivo", f"Mapeamento de portas & protocolos em {alvo_norm}", "info", "Sondando portas padrão e verificando criptografia (TLS/SSH vs Texto Claro) sem payloads ofensivos.")
            res_scan = NetworkAuditEngine.auditar_protocolos_e_portas(alvo_norm, sub_t)
            hosts = (res_scan.get("detalhes") or {}).get("hosts") or []
            portas_abertas = res_scan.get("portas_expostas", 0)
            _add_step(
                "Fase 3 • Superfície de Ataque",
                f"Descoberta concluída: {len(hosts)} host(s) ativo(s), {portas_abertas} porta(s) aberta(s)",
                "alerta" if portas_abertas > 0 else "ok",
                " | ".join(
                    f"{h['ip']}: {', '.join(str(p['porta']) + '/' + p.get('servico', '') + (' [CLARO]' if not p.get('criptografado') else ' [CRIPTO]') for p in h.get('portas', []))}"
                    for h in hosts[:5]
                ) or "Nenhuma porta aberta detectada na faixa informada.",
            )
            achados_raw = res_scan.get("achados_detectados") or []
            score = res_scan.get("score", 100)
        else:
            url_norm, host_norm = NetworkAuditEngine.validar_alvo_autorizado(alvo_limpo, "web_tls", escopo)
            _add_step("Fase 2 • Reconhecimento Defensivo", f"Resolução DNS, Handshake TLS & Cabeçalhos em {host_norm}", "info", f"Validando certificado SSL/TLS, headers OWASP e caminhos públicos (HEAD) em {url_norm}.")
            res_scan = NetworkAuditEngine.auditar_web_tls(url_norm, host_norm)
            det = res_scan.get("detalhes") or {}
            tls = det.get("tls") or {}
            ips_txt = ", ".join(det.get("ips_resolvidos") or []) or "-"
            _add_step(
                "Fase 3 • Criptografia & TLS",
                f"DNS ({ips_txt}) • TLS {tls.get('versao') or 'Erro'}",
                "critico" if tls.get("erro") else ("alerta" if (tls.get("dias_para_expirar") or 99) <= 15 else "ok"),
                f"Emissor: {tls.get('emissor') or '-'} • Cifra: {tls.get('cifra') or '-'} • Validade: {tls.get('dias_para_expirar', '-')} dia(s) • HTTP {det.get('http_status', det.get('http_erro', '-'))} ({det.get('tempo_resposta_ms', 0)} ms).",
            )
            hdrs = det.get("headers") or {}
            ausentes = [k for k, v in hdrs.items() if not v or v == "Ausente"]
            _add_step(
                "Fase 4 • Headers OWASP",
                f"{len(hdrs) - len(ausentes)}/{len(hdrs)} cabeçalhos defensivos ativos",
                "alerta" if ausentes else "ok",
                f"Headers ausentes: {', '.join(ausentes)}" if ausentes else "Todos os cabeçalhos OWASP verificados estão presentes.",
            )
            dirs = det.get("diretorios") or []
            dirs_exp = [d for d in dirs if d.get("acessivel") and d.get("risco") in {"Crítica", "Alta", "Média"}]
            _add_step(
                "Fase 5 • Exposição de Diretórios (HEAD)",
                f"{len(dirs)} caminhos verificados • {len(dirs_exp)} ponto(s) de atenção",
                "critico" if any(d.get("risco") == "Crítica" for d in dirs_exp) else ("alerta" if dirs_exp else "ok"),
                ", ".join(f"{d['caminho']} (HTTP {d['status_http']})" for d in dirs_exp) or "Nenhum arquivo ou diretório sensível (.env, .git, backup) acessível.",
            )
            achados_raw = res_scan.get("achados_detectados") or []
            score = res_scan.get("score", 100)
            alvo_norm = url_norm

        achados_enr = [
            _enriquecer_achado_patchbot({**a, "alvo": alvo_norm, "origem": f"Purple-Bot ({cenario['nome']})"})
            for a in achados_raw
        ]
        _add_step(
            "Fase Final • Análise Purple-Team",
            f"Diagnóstico finalizado — Nível de Defesa: {score}/100",
            "ok" if score >= 80 else ("alerta" if score >= 50 else "critico"),
            f"Total de {len(achados_enr)} ponto(s) de melhoria mapeado(s) com plano de blindagem Blue Team.",
        )

        criados = 0
        if registrar_plano and achados_raw:
            for a in achados_raw[:15]:
                self.criar_achado(
                    tenant["id"],
                    {
                        **a,
                        "alvo": alvo_norm,
                        "status": "Aberto",
                        "origem": f"Purple-Bot ({cenario['nome']})",
                    },
                    actor=actor,
                )
                criados += 1

        return {
            "modo": "alvo",
            "alvo": alvo_norm,
            "cenario": cenario,
            "nivel_defesa_percent": score,
            "timeline_execucao": timeline,
            "achados": achados_enr,
            "achados_gerados": criados,
            "detalhes": res_scan.get("detalhes") or {},
        }

    @staticmethod
    def escanear_documento_purple(filename: str, raw_bytes: bytes) -> dict[str, Any]:
        """Análise estática defensiva (sem executar o arquivo) para detectar macros, scripts, spoofing de extensão e indicadores de phishing/malware."""
        if not raw_bytes:
            raise ValueError("Arquivo vazio.")
        if len(raw_bytes) > 5 * 1024 * 1024:
            raise ValueError("O arquivo excede o limite de 5 MB para análise estática.")

        t_start = time.monotonic()
        timeline: list[dict[str, Any]] = []

        def _add_step(fase: str, titulo: str, status: str, detalhe: str) -> None:
            timeline.append({
                "fase": fase,
                "titulo": titulo,
                "status": status,
                "detalhe": detalhe,
                "tempo_ms": max(1, int((time.monotonic() - t_start) * 1000)),
            })

        nome_arq = SecurityValidator.sanitizar_texto((filename or "arquivo").rsplit("/", 1)[-1].rsplit("\\", 1)[-1])[:140]
        ext = nome_arq.rsplit(".", 1)[-1].lower() if "." in nome_arq else ""
        sha256_h = hashlib.sha256(raw_bytes).hexdigest()
        md5_h = hashlib.md5(raw_bytes).hexdigest()

        _add_step("Fase 1 • Assinatura & Hashes", f"Arquivo '{nome_arq}' ({len(raw_bytes)} bytes)", "info", f"SHA-256: {sha256_h[:32]}... • MD5: {md5_h}")

        # Identificação por Magic Bytes
        sig = "Texto / Desconhecido"
        if raw_bytes.startswith(b"MZ"):
            sig = "Executável Windows (PE/MZ)"
        elif raw_bytes.startswith(b"\x7fELF"):
            sig = "Executável Linux (ELF)"
        elif raw_bytes.startswith(b"%PDF-"):
            sig = "Documento PDF"
        elif raw_bytes.startswith(b"PK\x03\x04"):
            sig = "Arquivo ZIP / Office OpenXML (DOCX/XLSX/PPTX)"
        elif raw_bytes.startswith(b"\xd0\xcf\x11\xe0"):
            sig = "Documento OLE Composto (DOC/XLS antigo)"
        elif raw_bytes.startswith(b"\x89PNG"):
            sig = "Imagem PNG"
        elif raw_bytes.startswith(b"\xff\xd8\xff"):
            sig = "Imagem JPEG"

        indicadores: list[dict[str, str]] = []
        risco_pts = 0

        # Checagem de extensão disfarçada (spoofing)
        if sig.startswith("Executável") and ext not in {"exe", "dll", "msi", "elf", "bin"}:
            risco_pts += 60
            indicadores.append({
                "severidade": "Crítica",
                "titulo": f"Extensão disfarçada (Masquerading): arquivo '.{ext}' é na verdade {sig}!",
                "detalhe": "Técnica clássica de malware (MITRE T1036) para enganar usuários fingindo ser documento.",
            })
        elif ext in {"exe", "bat", "cmd", "vbs", "scr", "ps1", "hta", "js", "msi"}:
            risco_pts += 25
            indicadores.append({
                "severidade": "Alta",
                "titulo": f"Extensão executável ou script (.{ext})",
                "detalhe": "Arquivos executáveis/scripts recebidos por e-mail ou web nunca devem ser abertos sem validação prévia.",
            })

        _add_step(
            "Fase 2 • Magic Bytes & Tipo Real",
            f"Assinatura detectada: {sig}",
            "critico" if risco_pts >= 50 else ("alerta" if risco_pts > 0 else "ok"),
            f"Extensão informada: '.{ext or 'sem extensão'}' • Comparação com cabeçalho binário concluída.",
        )

        # Inspeção estrutural de DOCX/ZIP (Macros VBA e links externos)
        if raw_bytes.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                    nomes_zip = zf.namelist()
                    tem_macro = any("vbaproject.bin" in n.lower() for n in nomes_zip)
                    if tem_macro:
                        risco_pts += 50
                        indicadores.append({
                            "severidade": "Crítica",
                            "titulo": "Macro VBA detectada (vbaProject.bin) dentro do documento Office!",
                            "detalhe": "Macros VBA podem executar comandos silenciosos ao clicar em 'Habilitar Conteúdo'.",
                        })
                    ext_rels = 0
                    for n in nomes_zip:
                        if n.lower().endswith(".rels"):
                            txt_rel = zf.read(n).decode("utf-8", errors="ignore")
                            if 'TargetMode="External"' in txt_rel and ("http://" in txt_rel or "https://" in txt_rel):
                                ext_rels += 1
                    if ext_rels:
                        risco_pts += 15
                        indicadores.append({
                            "severidade": "Média",
                            "titulo": f"{ext_rels} referência(s) externa(s) encontrada(s) nos relacionamentos XML do documento",
                            "detalhe": "Verifique se links externos não apontam para templates remotos ou sites de phishing.",
                        })
                _add_step("Fase 3 • Estrutura Office/ZIP", "Inspeção de macros VBA e relacionamentos XML", "critico" if tem_macro else "ok", f"{len(nomes_zip)} arquivo(s) interno(s) inspecionado(s).")
            except zipfile.BadZipFile:
                _add_step("Fase 3 • Estrutura Office/ZIP", "ZIP inválido ou truncado", "alerta", "Não foi possível abrir o container ZIP.")

        # Inspeção estrutural de PDF (JavaScript / OpenAction / Launch)
        if raw_bytes.startswith(b"%PDF-"):
            pdf_tags = [
                (b"/JavaScript", "Crítica", 45, "Script JavaScript embutido no PDF (/JavaScript)"),
                (b"/JS", "Alta", 30, "Referência de script no PDF (/JS)"),
                (b"/OpenAction", "Alta", 30, "Ação automática ao abrir o PDF (/OpenAction)"),
                (b"/Launch", "Crítica", 50, "Comando de execução externa no PDF (/Launch)"),
                (b"/EmbeddedFile", "Média", 20, "Arquivo embutido oculto no PDF (/EmbeddedFile)"),
            ]
            encontradas_pdf = []
            for tag_b, sev_p, pts_p, desc_p in pdf_tags:
                if tag_b in raw_bytes:
                    risco_pts += pts_p
                    encontradas_pdf.append(tag_b.decode("ascii"))
                    indicadores.append({"severidade": sev_p, "titulo": desc_p, "detalhe": "Objetos ativos em PDF podem ser abusados em ataques de phishing."})
            _add_step(
                "Fase 3 • Inspeção de Objetos PDF",
                f"{len(encontradas_pdf)} objeto(s) ativo(s) encontrado(s)",
                "critico" if any(t in encontradas_pdf for t in ("/JavaScript", "/Launch")) else ("alerta" if encontradas_pdf else "ok"),
                f"Tags detectadas: {', '.join(encontradas_pdf)}" if encontradas_pdf else "Nenhuma tag de script automático (/JavaScript, /OpenAction, /Launch) detectada.",
            )

        # Varredura textual de padrões suspeitos e extração de URLs/IPs
        texto_raw = raw_bytes[:512 * 1024].decode("latin-1", errors="ignore")
        padroes_suspeitos = [
            (r"powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|-nop)", "Crítica", 45, "Comando PowerShell ofuscado/oculto detectado"),
            (r"(?:invoke-webrequest|downloadstring|wget\s+http|curl\s+.*\|\s*(?:sh|bash))", "Alta", 30, "Padrão de download remoto automatizado detectado"),
            (r"(?:cmd\.exe\s+/c|wscript\.shell|eval\s*\(|frombase64string)", "Alta", 25, "Chamada de shell ou avaliação dinâmica de código detectada"),
        ]
        for pat, sev_s, pts_s, desc_s in padroes_suspeitos:
            if re.search(pat, texto_raw, flags=re.IGNORECASE):
                risco_pts += pts_s
                indicadores.append({"severidade": sev_s, "titulo": desc_s, "detalhe": "Padrão compatível com dropper ou script suspeito."})

        urls_found = sorted(set(re.findall(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,140}", texto_raw)))[:15]
        _add_step(
            "Fase 4 • Indicadores & URLs",
            f"{len(indicadores)} indicador(es) de risco • {len(urls_found)} URL(s) extraída(s)",
            "critico" if risco_pts >= 50 else ("alerta" if risco_pts >= 15 else "ok"),
            f"URLs encontradas: {', '.join(urls_found[:4])}" if urls_found else "Nenhuma URL suspeita extraída do conteúdo textual.",
        )

        score_seg = max(0, 100 - min(100, risco_pts))
        nivel = "Seguro" if risco_pts == 0 else ("Atenção" if risco_pts < 30 else ("Alto Risco" if risco_pts < 60 else "Crítico"))
        recomendacoes = [
            "Não execute nem clique em 'Habilitar Conteúdo / Macros' se houver qualquer alerta acima.",
            f"Consulte o hash SHA-256 ({sha256_h}) no VirusTotal ou EDR corporativo para segunda opinião.",
            "Em caso de suspeita, isole o arquivo em quarentena e avise a equipe de TI.",
        ] if risco_pts > 0 else [
            "Nenhum indicador estático malicioso encontrado nesta triagem inicial.",
            "Mantenha o antivírus/EDR atualizado e confirme sempre o remetente antes de abrir anexos externos.",
        ]

        return {
            "modo": "documento",
            "arquivo": nome_arq,
            "tamanho_bytes": len(raw_bytes),
            "assinatura_real": sig,
            "hashes": {"sha256": sha256_h, "md5": md5_h},
            "nivel_risco": nivel,
            "nivel_defesa_percent": score_seg,
            "indicadores": indicadores,
            "urls_encontradas": urls_found,
            "recomendacoes": recomendacoes,
            "timeline_execucao": timeline,
        }

    @staticmethod
    def verificar_email_purple(email_ou_dominio: str, conteudo_email: str = "") -> dict[str, Any]:
        """Verifica autenticação DNS do domínio (MX, SPF, DMARC) e analisa sinais de phishing/spoofing no conteúdo."""
        bruto = SecurityValidator.sanitizar_texto(email_ou_dominio).strip().lower()
        if not bruto:
            raise ValueError("Informe um endereço de e-mail (ex: suporte@dominio.com.br) ou domínio para verificar.")

        t_start = time.monotonic()
        timeline: list[dict[str, Any]] = []

        def _add_step(fase: str, titulo: str, status: str, detalhe: str) -> None:
            timeline.append({
                "fase": fase,
                "titulo": titulo,
                "status": status,
                "detalhe": detalhe,
                "tempo_ms": max(1, int((time.monotonic() - t_start) * 1000)),
            })

        eh_email = "@" in bruto
        dominio = bruto.split("@", 1)[1].strip(".") if eh_email else _normalizar_dominio_escopo(bruto)
        if not dominio or "." not in dominio:
            raise ValueError("E-mail ou domínio inválido. Informe algo como usuario@empresa.com.br.")

        indicadores: list[dict[str, str]] = []
        risco_pts = 0

        _add_step("Fase 1 • Validação Sintática", f"Analisando '{bruto}' (Domínio: {dominio})", "info", "Verificando formato, punycode (homógrafos) e reputação básica do domínio.")

        if "xn--" in dominio:
            risco_pts += 35
            indicadores.append({
                "severidade": "Alta",
                "titulo": "Domínio usa Punycode (IDN / possível ataque homógrafo)",
                "detalhe": f"O domínio '{dominio}' contém caracteres internacionais codificados (xn--), frequentemente usados para imitar marcas legítimas.",
            })

        def _doh_query(name: str, qtype: str) -> list[str]:
            try:
                req = urllib.request.Request(
                    f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(qtype)}",
                    headers={"User-Agent": "SysFix-MailAuditor/2.9"},
                )
                with urllib.request.urlopen(req, timeout=3.5) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                return [str(a.get("data") or "").strip('"') for a in (data.get("Answer") or []) if a.get("data")]
            except Exception:
                return []

        mx_recs = _doh_query(dominio, "MX")
        txt_recs = _doh_query(dominio, "TXT")
        dmarc_recs = _doh_query(f"_dmarc.{dominio}", "TXT")

        spf_reg = next((r for r in txt_recs if "v=spf1" in r.lower()), "")
        dmarc_reg = next((r for r in dmarc_recs if "v=dmarc1" in r.lower()), "")

        if not mx_recs:
            risco_pts += 20
            indicadores.append({"severidade": "Média", "titulo": f"Nenhum registro MX encontrado para '{dominio}'", "detalhe": "O domínio pode não estar configurado para receber/enviar e-mails legítimos."})
        _add_step("Fase 2 • DNS & Servidores MX", f"{len(mx_recs)} servidor(es) MX encontrado(s)", "ok" if mx_recs else "alerta", ", ".join(mx_recs[:3]) or "Nenhum registro MX retornado.")

        if not spf_reg:
            risco_pts += 25
            indicadores.append({"severidade": "Alta", "titulo": f"Registro SPF ausente em '{dominio}'", "detalhe": "Sem SPF, terceiros podem falsificar e-mails se passando por este domínio (spoofing)."})
        elif "+all" in spf_reg.lower():
            risco_pts += 35
            indicadores.append({"severidade": "Crítica", "titulo": "SPF permissivo demais (+all)", "detalhe": "A diretiva '+all' autoriza qualquer servidor do mundo a enviar e-mails em nome do domínio."})
        _add_step("Fase 3 • Autenticação SPF", "SPF encontrado" if spf_reg else "SPF ausente!", "ok" if (spf_reg and "+all" not in spf_reg.lower()) else "alerta", spf_reg or "Nenhum registro TXT v=spf1 publicado.")

        if not dmarc_reg:
            risco_pts += 25
            indicadores.append({"severidade": "Alta", "titulo": f"Política DMARC ausente (_dmarc.{dominio})", "detalhe": "Sem DMARC, provedores não sabem se devem rejeitar ou colocar em quarentena e-mails falsificados."})
        elif "p=none" in dmarc_reg.lower():
            risco_pts += 10
            indicadores.append({"severidade": "Média", "titulo": "DMARC apenas em modo monitoramento (p=none)", "detalhe": "Recomenda-se evoluir gradualmente para p=quarantine ou p=reject."})
        _add_step("Fase 4 • Política DMARC", "DMARC ativo" if dmarc_reg else "DMARC ausente!", "ok" if (dmarc_reg and "p=none" not in dmarc_reg.lower()) else "alerta", dmarc_reg or f"Nenhum registro TXT em _dmarc.{dominio}.")

        # Análise opcional do conteúdo/cabeçalhos do e-mail colado
        corpo = str(conteudo_email or "").strip()
        links_corpo: list[str] = []
        if corpo:
            links_corpo = sorted(set(re.findall(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,160}", corpo)))[:15]
            termos_phish = [
                ("urgente", "Urgência artificial"),
                ("sua conta será bloqueada", "Ameaça de bloqueio de conta"),
                ("atualize sua senha", "Isca de troca de senha"),
                ("clique aqui para validar", "Isca de validação de credencial"),
                ("nota fiscal em anexo", "Isca de anexo/fatura"),
                ("boleto vencido", "Isca financeira"),
                ("pix", "Menção financeira/PIX"),
            ]
            ach_termos = [lbl for kw, lbl in termos_phish if kw in corpo.lower()]
            if ach_termos:
                risco_pts += min(30, len(ach_termos) * 12)
                indicadores.append({
                    "severidade": "Alta",
                    "titulo": f"Sinais de Engenharia Social / Phishing no texto ({', '.join(ach_termos)})",
                    "detalhe": "Combinação de urgência ou pedido de ação imediata típica de campanhas de phishing.",
                })
            for lnk in links_corpo:
                if re.match(r"^https?://\d{1,3}(?:\.\d{1,3}){3}", lnk):
                    risco_pts += 30
                    indicadores.append({"severidade": "Crítica", "titulo": f"Link aponta diretamente para IP: {lnk}", "detalhe": "Links para IPs numéricos sem domínio são forte indicador de phishing/malware."})
            _add_step("Fase 5 • Inspeção Anti-Phishing do Conteúdo", f"{len(links_corpo)} link(s) analisado(s)", "alerta" if ach_termos else "ok", f"Links: {', '.join(links_corpo[:3])}" if links_corpo else "Conteúdo textual inspecionado.")

        score_seg = max(0, 100 - min(100, risco_pts))
        nivel = "Confiável / Protegido" if risco_pts == 0 else ("Atenção" if risco_pts < 30 else ("Alto Risco" if risco_pts < 60 else "Crítico (Suspeita de Phishing/Spoofing)"))
        recomendacoes = [
            "Publicar/revisar registros DNS SPF (terminando em ~all ou -all), DKIM e DMARC (p=quarantine ou p=reject).",
            "Nunca clique em links suspeitos nem informe senhas/códigos 2FA por e-mail.",
            "Confirme solicitações financeiras ou de troca de senha por outro canal oficial (telefone/WhatsApp corporativo).",
        ]

        return {
            "modo": "email",
            "alvo": bruto,
            "dominio": dominio,
            "nivel_risco": nivel,
            "nivel_defesa_percent": score_seg,
            "autenticacao_dns": {"mx": mx_recs[:5], "spf": spf_reg, "dmarc": dmarc_reg},
            "indicadores": indicadores,
            "links_encontrados": links_corpo,
            "recomendacoes": recomendacoes,
            "timeline_execucao": timeline,
        }

    # ==================================================================
    # AUTOMAÇÕES DEFENSIVAS DE REDE & CAÇA AUTOMÁTICA POR FALHAS
    # ==================================================================

    def listar_automacoes_defesa(self, tenant_id: str) -> list[dict]:
        rows = self.store.list_items("cyber_automacoes", tenant_id)
        return sorted(rows, key=lambda r: str(r.get("criado_em") or ""), reverse=True)

    def criar_automacao_defesa(
        self,
        tenant: dict,
        payload: dict,
        actor: str = "",
        user_uid: str = "",
        user_email: str = "",
        is_admin: bool = False,
    ) -> dict:
        verificar_operador_autorizado_govkey(
            tenant, user_uid=user_uid, user_email=user_email, is_admin=is_admin
        )
        nome = SecurityValidator.sanitizar_texto(payload.get("nome"))
        if not nome:
            raise ValueError("Informe o nome da tarefa automatizada de defesa.")
        tipo = SecurityValidator.sanitizar_texto(payload.get("tipo")).lower()
        if tipo not in AUTOMACAO_DEFESA_TIPOS:
            raise ValueError("Tipo de automação defensiva inválido.")
        freq = SecurityValidator.sanitizar_texto(payload.get("frequencia")) or "Diária"
        if freq not in {"A cada 6h", "Diária", "Semanal", "Mensal", "Sob Demanda"}:
            freq = "Diária"
        alvo = SecurityValidator.sanitizar_texto(payload.get("alvo"))[:120] or "Ambiente Interno"

        # Se a tarefa envolver rede/domínio, valida formato com segurança antecipadamente
        escopo = list((tenant.get("cyber_governanca") or {}).get("escopo_autorizado") or [])
        if tipo == "monitor_ssl_headers":
            _, host_limpo = NetworkAuditEngine.validar_alvo_autorizado(alvo, "web_tls", escopo)
            alvo = host_limpo
        elif tipo == "varredura_portas_criticas" and alvo != "Ambiente Interno":
            alvo, _ = NetworkAuditEngine.validar_alvo_autorizado(alvo, "rede_privada", escopo)

        agora = _now_iso()
        item = {
            "id": f"caut_{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant["id"],
            "nome": nome[:140],
            "tipo": tipo,
            "tipo_label": AUTOMACAO_DEFESA_TIPOS[tipo],
            "alvo": alvo,
            "frequencia": freq,
            "auto_registrar_achados": bool(payload.get("auto_registrar_achados", True)),
            "ativo": bool(payload.get("ativo", True)),
            "ultima_execucao": "",
            "ultimo_status": "Aguardando 1ª execução",
            "ultimo_resumo": "",
            "ultimo_score": 100,
            "criado_por": SecurityValidator.sanitizar_texto(actor) or "Equipe",
            "criado_em": agora,
            "atualizado_em": agora,
        }
        return self.store.upsert_item("cyber_automacoes", item, tenant["id"])

    def executar_automacao_defesa(
        self,
        tenant: dict,
        item_id: str,
        actor: str = "",
        user_uid: str = "",
        user_email: str = "",
        is_admin: bool = False,
        users_list: list[dict] | None = None,
    ) -> dict[str, Any]:
        verificar_operador_autorizado_govkey(
            tenant, user_uid=user_uid, user_email=user_email, is_admin=is_admin
        )
        tid = tenant["id"]
        tarefa = self.store.get_item("cyber_automacoes", item_id, tid)
        if not tarefa:
            raise LookupError("Automação de segurança não encontrada.")

        tipo = tarefa.get("tipo")
        alvo = tarefa.get("alvo") or "Ambiente Interno"
        auto_achados = bool(tarefa.get("auto_registrar_achados", True))
        gov = tenant.get("cyber_governanca") or {}

        achados_novos: list[dict[str, Any]] = []
        itens_afetados: list[dict[str, Any]] = []
        detalhes_exec: dict[str, Any] = {}
        score = 100
        resumo_exec = ""

        def _montar_plano_resolucao(achados_enr: list[dict[str, Any]]) -> list[dict[str, Any]]:
            plano: list[dict[str, Any]] = []
            for idx_p, a in enumerate(achados_enr, start=1):
                plano.append({
                    "prioridade": idx_p,
                    "titulo": a.get("titulo") or "Item a corrigir",
                    "severidade": a.get("severidade") or "Média",
                    "sla": a.get("sla_recomendado") or "30 dias",
                    "cvss_score": a.get("cvss_score"),
                    "cve_cwe": a.get("cve_cwe") or "",
                    "o_que_fazer": a.get("recomendacao") or "",
                    "passos": list(a.get("passos_remediacao") or []),
                    "comando_validacao": a.get("comando_validacao") or "",
                })
            return plano

        if tipo in {"monitor_ssl_headers", "varredura_portas_criticas"} and alvo != "Ambiente Interno":
            if not gov.get("permitir_auditoria_rede"):
                raise PermissionError(
                    "Para rodar varreduras ativas de rede/SSL, o gestor precisa ativar a chave geral no Gov-Key."
                )
            modo = "web_tls" if tipo == "monitor_ssl_headers" else "protocolos_pacotes"
            exec_aud = self.executar_auditoria_rede(
                tenant=tenant,
                alvo=alvo,
                tipo_auditoria=modo,
                registrar_achados=auto_achados,
                actor=actor,
                user_uid=user_uid,
                user_email=user_email,
                is_admin=is_admin,
            )
            aud_obj = exec_aud["auditoria"]
            score = aud_obj["score"]
            qtd = exec_aud["achados_criados"]
            det_aud = aud_obj.get("detalhes") or {}
            detalhes_exec = det_aud
            achados_raw = aud_obj.get("achados") or det_aud.get("achados") or []
            achados_enr = [
                _enriquecer_achado_patchbot({**a, "alvo": alvo, "origem": f"Auto-Shield ({modo})"})
                for a in achados_raw
            ]
            if modo == "web_tls":
                tls_d = det_aud.get("tls") or {}
                itens_afetados.append({
                    "tipo": "Web / TLS",
                    "nome": alvo,
                    "detalhe": f"HTTP {det_aud.get('http_status', det_aud.get('http_erro', '-'))} • TLS: {tls_d.get('versao', tls_d.get('erro', '-'))} • Dias p/ expirar: {tls_d.get('dias_para_expirar', '-')}",
                    "status": "Alerta" if achados_enr else "Conforme",
                })
                for h_k, h_v in (det_aud.get("headers") or {}).items():
                    if not h_v or h_v == "Ausente":
                        itens_afetados.append({
                            "tipo": "Header OWASP Ausente",
                            "nome": h_k,
                            "detalhe": f"Cabeçalho defensivo '{h_k}' não encontrado em {alvo}",
                            "status": "Ausente",
                        })
            else:
                for h_info in det_aud.get("hosts") or []:
                    for p_info in h_info.get("portas") or []:
                        itens_afetados.append({
                            "tipo": f"Porta {p_info.get('porta')}/{p_info.get('transporte', 'TCP')}",
                            "nome": f"{h_info.get('ip')} ({p_info.get('servico', '-')})",
                            "detalhe": p_info.get("banner") or f"Protocolo {p_info.get('protocolo_detectado', '-')} • {p_info.get('latencia_ms', 0)} ms",
                            "status": p_info.get("severidade") or "Aberta",
                        })
            plano_res = _montar_plano_resolucao(achados_enr)
            resumo_exec = f"Auditoria automática concluída em {alvo}: Score {score}/100 ({len(achados_enr)} achado(s) e {len(plano_res)} ação(ões) no plano de resolução)."
            atualizada = self.store.update_item(
                "cyber_automacoes",
                item_id,
                {
                    "ultima_execucao": _now_iso(),
                    "ultimo_status": "Alerta" if achados_enr else "Protegido",
                    "ultimo_resumo": resumo_exec,
                    "ultimo_score": score,
                    "ultimos_achados": achados_enr[:25],
                    "ultimos_itens_afetados": itens_afetados[:40],
                    "ultimo_plano_resolucao": plano_res[:25],
                    "ultimo_detalhes": detalhes_exec,
                    "atualizado_em": _now_iso(),
                },
                tid,
            )
            return {
                "automacao": atualizada,
                "achados_criados": qtd,
                "resumo": resumo_exec,
                "achados": achados_enr,
                "itens_afetados": itens_afetados,
                "plano_resolucao": plano_res,
            }

        if tipo == "auditoria_contas_2fa_senhas":
            usuarios = users_list or []
            ativos_u = [u for u in usuarios if u.get("ativo", True)]
            sem_2fa = [u for u in ativos_u if not u.get("mfa_enabled")]
            senha_prov = [u for u in ativos_u if u.get("must_change_password")]
            for u in sem_2fa:
                itens_afetados.append({
                    "tipo": "Sem 2FA (TOTP)",
                    "nome": u.get("nome") or u.get("email") or "Usuário",
                    "detalhe": f"{u.get('email', '-')} • Perfil: {u.get('role', 'tecnico')}",
                    "status": "Crítico" if u.get("role") == "admin" else "Alta",
                })
            for u in senha_prov:
                itens_afetados.append({
                    "tipo": "Senha Provisória",
                    "nome": u.get("nome") or u.get("email") or "Usuário",
                    "detalhe": f"{u.get('email', '-')} • Ainda não trocou a senha inicial",
                    "status": "Média",
                })
            if sem_2fa:
                score -= min(45, len(sem_2fa) * 15)
                lista_emails = ", ".join(str(u.get("email") or u.get("nome") or "-") for u in sem_2fa[:6])
                achados_novos.append({
                    "titulo": f"[Auto-Shield] {len(sem_2fa)} colaborador(es) ativo(s) sem 2FA habilitado",
                    "severidade": "Alta",
                    "categoria": "Automação IAM / 2FA",
                    "alvo": "Contas da Equipe",
                    "evidencia": f"Contas sem 2FA ({len(sem_2fa)}/{len(ativos_u)}): {lista_emails}",
                    "recomendacao": "Solicitar ativação imediata do 2FA TOTP no menu Minha Segurança de cada colaborador listado.",
                })
            if senha_prov:
                score -= min(30, len(senha_prov) * 10)
                lista_prov = ", ".join(str(u.get("email") or u.get("nome") or "-") for u in senha_prov[:6])
                achados_novos.append({
                    "titulo": f"[Auto-Shield] {len(senha_prov)} conta(s) ainda com senha provisória de 1º acesso",
                    "severidade": "Média",
                    "categoria": "Automação IAM / Senhas",
                    "alvo": "Contas da Equipe",
                    "evidencia": f"Contas pendentes de troca de senha: {lista_prov}",
                    "recomendacao": "Confirmar conclusão do primeiro login com troca de senha ou desativar contas não utilizadas.",
                })
            resumo_exec = (
                f"Contas verificadas: {len(ativos_u)} ativas • {len(sem_2fa)} sem 2FA • {len(senha_prov)} com senha provisória."
            )

        elif tipo == "auditoria_iot_cftv_hardening":
            ativos = self.listar_automacao(tid)
            falhos = [
                a for a in ativos
                if a.get("status_auditoria") in {"Crítico", "Alerta"}
                or not (a.get("checks") or {}).get("senha_padrao_alterada")
                or not (a.get("checks") or {}).get("rede_segmentada")
            ]
            for a in falhos:
                chks = a.get("checks") or {}
                pend_chks = [
                    lbl for k, lbl in (
                        ("senha_padrao_alterada", "Senha padrão não alterada"),
                        ("firmware_atualizado", "Firmware desatualizado"),
                        ("rede_segmentada", "Fora de VLAN isolada"),
                        ("energia_backup_ok", "Sem nobreak/energia backup"),
                        ("monitoramento_ativo", "Sem monitoramento ativo"),
                    ) if not chks.get(k)
                ]
                itens_afetados.append({
                    "tipo": AUTOMACAO_PILARES.get(a.get("pilar", ""), a.get("pilar", "Ativo")),
                    "nome": a.get("nome") or "Dispositivo",
                    "detalhe": f"IP/MAC: {a.get('ip_mac') or '-'} • VLAN: {a.get('vlan') or '-'} • Falhas: {', '.join(pend_chks) or a.get('status_auditoria')}",
                    "status": a.get("status_auditoria") or "Alerta",
                })
            if not ativos:
                score = 85
                resumo_exec = "Nenhum dispositivo CFTV/IoT cadastrado ainda para auditoria automática."
            else:
                score = max(15, 100 - len(falhos) * 18)
                if falhos:
                    nomes = ", ".join(str(x.get("nome") or "Ativo") for x in falhos[:5])
                    achados_novos.append({
                        "titulo": f"[Auto-Shield] {len(falhos)} ativo(s) de CFTV/IoT com falha de hardening ({nomes})",
                        "severidade": "Alta",
                        "categoria": "Automação CFTV & IoT",
                        "alvo": "Parque de Automação",
                        "evidencia": f"Dispositivos com pendência ({len(falhos)}/{len(ativos)}): {nomes}",
                        "recomendacao": "Alterar senhas padrão de fábrica, atualizar firmware e isolar em VLAN dedicada de CFTV/IoT.",
                    })
                resumo_exec = f"{len(ativos)} ativo(s) CFTV/IoT inspecionados: {len(falhos)} com falha de segurança."

        else:
            # conformidade_backup_cis ou varredura interna sem CIDR externo
            chk = self.obter_checklist_cyber(tid)
            pendentes = [c for c in chk if c.get("status") in {"Pendente", "Parcial"}]
            for c in pendentes:
                itens_afetados.append({
                    "tipo": c.get("framework") or "CIS v8",
                    "nome": c.get("controle") or "Controle",
                    "detalhe": f"Status atual: {c.get('status')} • Responsável: {c.get('responsavel') or 'Não definido'}",
                    "status": c.get("status") or "Pendente",
                })
            score = max(10, round(((len(chk) - len(pendentes)) / max(1, len(chk))) * 100))
            if pendentes:
                lista_ctrl = "; ".join(str(c.get("controle") or "")[:60] for c in pendentes[:4])
                achados_novos.append({
                    "titulo": f"[Auto-Shield] {len(pendentes)} controle(s) CIS/NIST/LGPD pendentes de conformidade",
                    "severidade": "Alta" if any("backup" in str(c.get("controle", "")).lower() or "mfa" in str(c.get("controle", "")).lower() for c in pendentes) else "Média",
                    "categoria": "Automação de Conformidade / Backup",
                    "alvo": "Controles Internos",
                    "evidencia": f"Controles pendentes ({len(pendentes)}/{len(chk)}): {lista_ctrl}",
                    "recomendacao": f"Priorizar regularização de: {pendentes[0].get('controle', 'controles pendentes')}.",
                })
            resumo_exec = f"Checklist CIS/NIST auditado: {len(chk) - len(pendentes)}/{len(chk)} controles Conformes ({len(pendentes)} pendente(s))."

        achados_enr = [
            _enriquecer_achado_patchbot({**ach, "origem": f"Auto-Shield ({AUTOMACAO_DEFESA_TIPOS.get(tipo, tipo)})"})
            for ach in achados_novos
        ]
        plano_res = _montar_plano_resolucao(achados_enr)

        criados = 0
        if auto_achados:
            for ach in achados_novos:
                self.criar_achado(
                    tid,
                    {**ach, "status": "Aberto", "origem": f"Auto-Shield ({AUTOMACAO_DEFESA_TIPOS.get(tipo, tipo)})"},
                    actor=actor,
                )
                criados += 1

        atualizada = self.store.update_item(
            "cyber_automacoes",
            item_id,
            {
                "ultima_execucao": _now_iso(),
                "ultimo_status": "Alerta" if achados_enr else "Protegido",
                "ultimo_resumo": resumo_exec,
                "ultimo_score": max(0, min(100, score)),
                "ultimos_achados": achados_enr[:25],
                "ultimos_itens_afetados": itens_afetados[:40],
                "ultimo_plano_resolucao": plano_res[:25],
                "ultimo_detalhes": detalhes_exec,
                "atualizado_em": _now_iso(),
            },
            tid,
        )
        return {
            "automacao": atualizada,
            "achados_criados": criados,
            "resumo": resumo_exec,
            "achados": achados_enr,
            "itens_afetados": itens_afetados,
            "plano_resolucao": plano_res,
        }

    def excluir_automacao_defesa(self, tenant_id: str, item_id: str) -> bool:
        return self.store.delete_item("cyber_automacoes", item_id, tenant_id)

    @staticmethod
    def gerar_script_protecao_rede(tipo_script: str) -> tuple[bytes, str, str]:
        t = (tipo_script or "firewall_windows_ps1").strip().lower()
        if t == "firewall_windows_ps1":
            conteudo = (
                "# SysFix Auto-Shield - Script Defensivo de Blindagem Windows (Blue Team)\n"
                "# Execute como Administrador em estacoes/servidores Windows para reduzir superficie de ataque.\n"
                "Write-Host '1. Desativando protocolo legado SMBv1 (Anti-WannaCry/Ransomware)...'\n"
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue\n"
                "Write-Host '2. Bloqueando portas inseguras de entrada (Telnet 23, TFTP 69)...'\n"
                "New-NetFirewallRule -DisplayName 'SysFix-Block-Telnet-In' -Direction Inbound -Protocol TCP -LocalPort 23 -Action Block -ErrorAction SilentlyContinue\n"
                "Write-Host '3. Listando portas TCP em escuta para auditoria local...'\n"
                "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize\n"
            ).encode("utf-8")
            return conteudo, "text/plain; charset=utf-8", "sysfix_blindagem_windows.ps1"

        if t == "hardening_linux_ufw_sh":
            conteudo = (
                "#!/usr/bin/env bash\n"
                "# SysFix Auto-Shield - Hardening Defensivo Linux (UFW + Auditoria de Portas)\n"
                "set -e\n"
                "echo '[SysFix] Aplicando politica padrao Deny-Incoming no UFW...'\n"
                "sudo ufw default deny incoming\n"
                "sudo ufw default allow outgoing\n"
                "echo '[SysFix] Aplicando limitacao anti-bruteforce no SSH (porta 22/tcp)...'\n"
                "sudo ufw limit 22/tcp\n"
                "echo '[SysFix] Servicos expostos atualmente neste servidor:'\n"
                "ss -tulnp\n"
            ).encode("utf-8")
            return conteudo, "text/x-shellscript; charset=utf-8", "sysfix_hardening_linux.sh"

        if t == "tarefa_agendada_monitor_ps1":
            conteudo = (
                "# SysFix Auto-Shield - Monitor Diário de Portas & Certificado HTTPS\n"
                "param([string]$Dominio = 'suaempresa.com.br', [string]$Subrede = '192.168.1')\n"
                "$relatorio = @{ dominio = $Dominio; verificado_em = (Get-Date -Format o); alertas = @() }\n"
                "try {\n"
                "  $tcp = New-Object System.Net.Sockets.TcpClient($Dominio, 443)\n"
                "  $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false)\n"
                "  $ssl.AuthenticateAsClient($Dominio)\n"
                "  $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)\n"
                "  $dias = ($cert.NotAfter - (Get-Date)).Days\n"
                "  $relatorio['ssl_dias_restantes'] = $dias\n"
                "  if ($dias -le 15) { $relatorio.alertas += \"Certificado SSL expira em $dias dias\" }\n"
                "  $tcp.Close()\n"
                "} catch { $relatorio.alertas += \"Falha ao validar HTTPS em $Dominio\" }\n"
                "$relatorio | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 'monitor_diario_sysfix.json'\n"
                "Write-Host 'Monitoramento concluido: monitor_diario_sysfix.json'\n"
            ).encode("utf-8")
            return conteudo, "text/plain; charset=utf-8", "sysfix_monitor_diario.ps1"

        raise ValueError("Tipo de script defensivo inválido.")

    # ==========================================================================
    # SEARCH-BOT (GOOGLE CUSTOM SEARCH JSON API — OSINT & ANÁLISE WEB DEFENSIVA)
    # ==========================================================================

    @staticmethod
    def _extrair_dominio_osint(alvo: str) -> str:
        bruto = str(alvo or "").strip()
        if not bruto:
            return ""
        if "://" in bruto:
            parsed = urllib.parse.urlparse(bruto)
            host = (parsed.hostname or "").strip().lower()
        else:
            host = bruto.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower()
            if ":" in host and not host.startswith("["):
                host = host.split(":", 1)[0]
        host = re.sub(r"[^a-z0-9.\-*]", "", host)
        return host[:180]

    def _resolver_credenciais_google_cse(self, tenant: dict[str, Any] | None) -> dict[str, Any]:
        tid = str((tenant or {}).get("id") or "default")
        try:
            saved = self.store.get_item("cyber_google_config", "google_cse", tid)
        except Exception:
            saved = None
        if saved:
            prov = str(saved.get("provider") or "google_cse").strip().lower()
            if prov not in {"serper", "serpapi", "google_cse"}:
                prov = "google_cse"
            s_key = str(saved.get("api_key") or "").strip()
            s_cx = str(saved.get("cx") or "").strip()
            if prov in {"serper", "serpapi"} and s_key:
                return {"provider": prov, "api_key": s_key, "cx": "", "origem": "tenant", "configurado": True}
            if prov == "google_cse" and s_key and s_cx:
                return {"provider": "google_cse", "api_key": s_key, "cx": s_cx, "origem": "tenant", "configurado": True}

        # Fallback para variáveis de ambiente (prioridade: Serper -> SerpAPI -> Google CSE)
        serper_env = str(os.getenv("SERPER_API_KEY") or "").strip()
        if serper_env:
            return {"provider": "serper", "api_key": serper_env, "cx": "", "origem": "env", "configurado": True}
        serpapi_env = str(os.getenv("SERPAPI_API_KEY") or "").strip()
        if serpapi_env:
            return {"provider": "serpapi", "api_key": serpapi_env, "cx": "", "origem": "env", "configurado": True}
        e_key = str(os.getenv("GOOGLE_CSE_API_KEY") or "").strip()
        e_cx = str(os.getenv("GOOGLE_CSE_CX") or "").strip()
        if e_key and e_cx:
            return {"provider": "google_cse", "api_key": e_key, "cx": e_cx, "origem": "env", "configurado": True}
        return {"provider": "serper", "api_key": "", "cx": "", "origem": "nao_configurado", "configurado": False}

    def salvar_config_pesquisa_google(
        self,
        tenant: dict[str, Any],
        api_key: str = "",
        cx: str = "",
        limpar: bool = False,
        actor: str = "",
        provider: str = "serper",
    ) -> dict[str, Any]:
        tid = str(tenant.get("id") or "default")
        if limpar:
            self.store.delete_item("cyber_google_config", "google_cse", tid)
            return self.obter_config_pesquisa_google(tenant)
        prov = str(provider or "serper").strip().lower()
        if prov not in {"serper", "serpapi", "google_cse"}:
            raise ValueError("Provedor inválido. Use: serper, serpapi ou google_cse.")
        k = str(api_key or "").strip()
        c = str(cx or "").strip()
        if not k or len(k) < 10:
            raise ValueError("Informe uma API Key válida.")
        if prov == "google_cse" and (not c or len(c) < 5):
            raise ValueError("Para Google Custom Search (Legado), informe também o Search Engine ID (CX).")
        payload_cfg = {
            "id": "google_cse",
            "tenant_id": tid,
            "provider": prov,
            "api_key": k[:220],
            "cx": c[:120] if prov == "google_cse" else "",
            "atualizado_em": _now_iso(),
            "atualizado_por": actor or "Admin",
        }
        self.store.upsert_item("cyber_google_config", payload_cfg, tid)
        return self.obter_config_pesquisa_google(tenant)

    def listar_pesquisas_google(self, tenant_id: str) -> list[dict[str, Any]]:
        return self.store.list_items("cyber_pesquisas_google", tenant_id)[:30]

    def excluir_pesquisa_google(self, tenant_id: str, item_id: str) -> bool:
        return self.store.delete_item("cyber_pesquisas_google", item_id, tenant_id)

    def obter_config_pesquisa_google(self, tenant: dict[str, Any]) -> dict[str, Any]:
        tid = str(tenant.get("id") or "default")
        creds = self._resolver_credenciais_google_cse(tenant)
        key_preview = ""
        cx_preview = ""
        if creds["api_key"]:
            k = creds["api_key"]
            key_preview = f"{k[:6]}…{k[-4:]}" if len(k) > 12 else "****"
        if creds["cx"]:
            c = creds["cx"]
            cx_preview = f"{c[:6]}…{c[-4:]}" if len(c) > 12 else c
        prov_nomes = {
            "serper": "Serper.dev (Google API)",
            "serpapi": "SerpAPI (Google API)",
            "google_cse": "Google Custom Search (Legado)",
        }
        return {
            "configurado": creds["configurado"],
            "provider": creds["provider"],
            "provider_nome": prov_nomes.get(creds["provider"], creds["provider"]),
            "origem": creds["origem"],
            "api_key_preview": key_preview,
            "cx_preview": cx_preview,
            "presets": GOOGLE_OSINT_PRESETS,
            "historico": self.listar_pesquisas_google(tid),
        }

    @classmethod
    def montar_query_google_osint(
        cls,
        preset: str = "livre",
        alvo: str = "",
        termo: str = "",
        frase_exata: str = "",
        inurl: str = "",
        intitle: str = "",
        intext: str = "",
        filetype: str = "",
        excluir: str = "",
        extra_raw: str = "",
    ) -> dict[str, Any]:
        preset_key = str(preset or "livre").strip().lower()
        dominio = cls._extrair_dominio_osint(alvo)
        partes: list[str] = []

        if preset_key == "paginas_indexadas":
            if dominio:
                partes.append(f"site:{dominio}")
        elif preset_key == "subdominios":
            if dominio:
                base_dom = dominio[4:] if dominio.startswith("www.") else dominio
                partes.append(f"site:*.{base_dom}")
                partes.append(f"-site:www.{base_dom}")
        elif preset_key == "documentos_publicos":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append("(filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv)")
        elif preset_key == "paineis_login":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append('(inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard OR intitle:"login")')
        elif preset_key == "diretorios_abertos":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append('intitle:"index of"')
        elif preset_key == "arquivos_config_backup":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append("(filetype:env OR filetype:bak OR filetype:sql OR filetype:log OR filetype:conf OR filetype:xml)")
        elif preset_key == "apis_endpoints":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append("(inurl:api OR inurl:swagger OR inurl:graphql OR inurl:docs OR filetype:json)")
        elif preset_key == "erros_tecnologias":
            if dominio:
                partes.append(f"site:{dominio}")
            partes.append('("Fatal error" OR "Warning:" OR "Stack trace" OR "powered by" OR "phpinfo")')
        elif preset_key == "reputacao_mencoes":
            if dominio:
                partes.append(f'"{dominio}"')
                partes.append(f"-site:{dominio}")
            partes.append("(vulnerabilidade OR CVE OR vazamento OR phishing OR status OR incidente)")
        else:
            if dominio:
                partes.append(f"site:{dominio}")

        termo_limpo = str(termo or "").strip()
        if termo_limpo:
            partes.append(termo_limpo[:200])

        frase_limpa = str(frase_exata or "").strip().strip('"')
        if frase_limpa:
            partes.append(f'"{frase_limpa[:140]}"')

        for op_nome, op_val in (
            ("inurl", inurl),
            ("intitle", intitle),
            ("intext", intext),
        ):
            v = str(op_val or "").strip()
            if v:
                v_clean = v.strip('"')[:120]
                partes.append(f'{op_nome}:"{v_clean}"' if " " in v_clean else f"{op_nome}:{v_clean}")

        ft_limpo = re.sub(r"[^a-z0-9]", "", str(filetype or "").strip().lower().lstrip("."))[:16]
        if ft_limpo:
            partes.append(f"filetype:{ft_limpo}")

        excl_limpo = str(excluir or "").strip()
        if excl_limpo:
            for token in re.split(r"[\s,;]+", excl_limpo):
                tk = token.strip().lstrip("-")
                if tk:
                    partes.append(f"-{tk[:60]}")

        extra_limpo = str(extra_raw or "").strip()
        if extra_limpo:
            partes.append(extra_limpo[:220])

        query_final = re.sub(r"\s+", " ", " ".join(partes)).strip()
        if not query_final:
            raise ValueError("Informe ao menos um domínio/link, preset ou argumento de pesquisa.")

        google_url = f"https://www.google.com/search?q={urllib.parse.quote_plus(query_final)}"
        return {
            "query": query_final,
            "dominio": dominio,
            "preset": preset_key,
            "google_url": google_url,
            "filetype": ft_limpo,
        }

    @staticmethod
    def _analisar_resultado_osint(item: dict[str, Any], dominio_alvo: str = "") -> dict[str, Any]:
        link = str(item.get("link") or "").strip()
        titulo = str(item.get("title") or "").strip()
        snippet = str(item.get("snippet") or "").strip()
        display_link = str(item.get("displayLink") or "").strip()
        mime = str(item.get("mime") or "").strip()
        file_format = str(item.get("fileFormat") or "").strip()

        texto_comb = f"{link} {titulo} {snippet}".lower()
        severidade = "Informativa"
        categoria = "Página Indexada"
        diagnostico = "Conteúdo público indexado normalmente pelo Google."
        recomendacao = "Revise periodicamente se esta URL deve permanecer pública ou receber X-Robots-Tag: noindex."

        if re.search(r"\.(env|sql|bak|backup|old|dump|key|pem|p12|htpasswd|kdbx)(\?|$|/)", link.lower()):
            severidade = "Crítica"
            categoria = "Arquivo Sensível / Backup Exposto"
            diagnostico = "Extensão de arquivo sensível ou backup detectada em resultado público do Google."
            recomendacao = "Remova o arquivo imediatamente da raiz web, rotacione credenciais potencialmente expostas e solicite remoção do índice no Google Search Console."
        elif "index of /" in texto_comb or "parent directory" in texto_comb:
            severidade = "Alta"
            categoria = "Listagem de Diretório Aberta"
            diagnostico = "Possível directory listing ativo expondo estrutura interna de arquivos."
            recomendacao = "Desative autoindex no Nginx/Apache (`autoindex off;` ou `Options -Indexes`) e restrinja acesso."
        elif any(k in texto_comb for k in ("fatal error", "stack trace", "phpinfo()", "traceback (most recent", "sqlstate[")):
            severidade = "Alta"
            categoria = "Vazamento de Erro / Debug"
            diagnostico = "Mensagem de erro técnico ou modo debug indexado publicamente."
            recomendacao = "Desative modo DEBUG em produção (`display_errors=Off`) e oculte stacktraces de usuários finais."
        elif any(k in link.lower() for k in ("/admin", "/wp-admin", "/login", "/painel", "/dashboard", "/phpmyadmin", "/cpanel", "/manager")):
            severidade = "Média"
            categoria = "Painel Administrativo / Login Indexado"
            diagnostico = "Interface de autenticação ou administração acessível e indexada nos buscadores."
            recomendacao = "Restrinja o acesso via VPN/IP allowlist, adicione `noindex` e habilite 2FA + rate limiting."
        elif re.search(r"\.(pdf|docx?|xlsx?|pptx?|csv|xml|json|log|conf)(\?|$)", link.lower()) or bool(file_format):
            severidade = "Média"
            categoria = f"Documento / Arquivo Público ({file_format or mime or 'Arquivo'})"
            diagnostico = "Documento ou arquivo de dados indexado publicamente — verifique se há dados pessoais (LGPD) ou metadados internos."
            recomendacao = "Valide se o documento pode ser público; caso contenha dados internos/LGPD, proteja com autenticação e remova do índice."
        elif any(k in link.lower() for k in ("/api/", "/swagger", "/graphql", "/openapi", "/api-docs")):
            severidade = "Média"
            categoria = "Endpoint / Documentação de API"
            diagnostico = "Documentação ou rota de API descoberta na indexação pública."
            recomendacao = "Garanta autenticação obrigatória em todos os endpoints e desative Swagger público em produção."

        return {
            "titulo": titulo or link,
            "link": link,
            "display_link": display_link,
            "snippet": snippet,
            "mime": mime,
            "file_format": file_format,
            "severidade": severidade,
            "categoria": categoria,
            "diagnostico": diagnostico,
            "recomendacao": recomendacao,
            "dominio_alvo": dominio_alvo,
        }

    def executar_pesquisa_google(
        self,
        tenant: dict[str, Any],
        preset: str = "livre",
        alvo: str = "",
        termo: str = "",
        frase_exata: str = "",
        inurl: str = "",
        intitle: str = "",
        intext: str = "",
        filetype: str = "",
        excluir: str = "",
        extra_raw: str = "",
        periodo: str = "",
        quantidade: int = 10,
        start: int = 1,
        actor: str = "",
    ) -> dict[str, Any]:
        tid = str(tenant.get("id") or "default")
        montado = self.montar_query_google_osint(
            preset=preset,
            alvo=alvo,
            termo=termo,
            frase_exata=frase_exata,
            inurl=inurl,
            intitle=intitle,
            intext=intext,
            filetype=filetype,
            excluir=excluir,
            extra_raw=extra_raw,
        )
        query_final = montado["query"]
        dominio = montado["dominio"]
        google_url = montado["google_url"]

        num_safe = max(1, min(10, int(quantidade or 10)))
        start_safe = max(1, min(91, int(start or 1)))
        periodo_clean = str(periodo or "").strip().lower()
        if periodo_clean not in {"", "d1", "w1", "m1", "m6", "y1"}:
            periodo_clean = ""

        # Consultas defensivas complementares para o mesmo domínio
        consultas_sugeridas: list[dict[str, str]] = []
        if dominio:
            for p_info in GOOGLE_OSINT_PRESETS:
                if p_info["id"] == "livre":
                    continue
                try:
                    q_s = self.montar_query_google_osint(preset=p_info["id"], alvo=dominio)
                    consultas_sugeridas.append({
                        "id": p_info["id"],
                        "nome": p_info["nome"],
                        "query": q_s["query"],
                        "google_url": q_s["google_url"],
                    })
                except Exception:
                    continue

        creds = self._resolver_credenciais_google_cse(tenant)
        provider_ativo = creds.get("provider") or "serper"
        resultados: list[dict[str, Any]] = []
        total_estimado = 0
        tempo_busca_seg = 0.0
        modo = "google_api"
        aviso_api = ""

        tbs_map = {"d1": "qdr:d", "w1": "qdr:w", "m1": "qdr:m", "m6": "qdr:m6", "y1": "qdr:y"}

        if not creds["configurado"]:
            modo = "construtor_assistido"
            aviso_api = (
                "API de busca Google ainda não configurada. A query completa e os links oficiais foram montados abaixo; "
                "clique em 'Configurar Google API' e cole sua chave do Serper.dev (2.500 buscas grátis) ou SerpAPI para receber os resultados ao vivo dentro do SysFix."
            )
        elif provider_ativo == "serper":
            t0 = time.monotonic()
            page_num = max(1, ((start_safe - 1) // num_safe) + 1)
            payload_serper: dict[str, Any] = {
                "q": query_final,
                "gl": "br",
                "hl": "pt-br",
                "num": num_safe,
                "page": page_num,
            }
            if periodo_clean and periodo_clean in tbs_map:
                payload_serper["tbs"] = tbs_map[periodo_clean]
            req = urllib.request.Request(
                "https://google.serper.dev/search",
                data=json.dumps(payload_serper).encode("utf-8"),
                method="POST",
                headers={
                    "X-API-KEY": creds["api_key"],
                    "Content-Type": "application/json",
                    "User-Agent": "SysFix-SearchBot-OSINT/2.9",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=14) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                tempo_busca_seg = round(time.monotonic() - t0, 3)
                organic = body.get("organic") or []
                total_estimado = len(organic)
                for raw_item in organic:
                    norm = {
                        "title": raw_item.get("title") or "",
                        "link": raw_item.get("link") or "",
                        "displayLink": urllib.parse.urlparse(str(raw_item.get("link") or "")).hostname or "",
                        "snippet": raw_item.get("snippet") or "",
                        "mime": "",
                        "fileFormat": "",
                    }
                    resultados.append(self._analisar_resultado_osint(norm, dominio))
            except urllib.error.HTTPError as he:
                err_txt = ""
                try:
                    err_json = json.loads(he.read().decode("utf-8", errors="replace"))
                    err_txt = str(err_json.get("message") or err_json.get("error") or "")
                except Exception:
                    err_txt = str(he)
                modo = "erro_api"
                aviso_api = f"Serper.dev retornou HTTP {he.code}: {err_txt or 'verifique sua API Key e créditos.'}"
            except Exception as exc:
                modo = "erro_api"
                aviso_api = f"Não foi possível conectar ao Serper.dev: {exc}"
        elif provider_ativo == "serpapi":
            t0 = time.monotonic()
            params_sp: dict[str, Any] = {
                "engine": "google",
                "api_key": creds["api_key"],
                "q": query_final,
                "hl": "pt-br",
                "gl": "br",
                "num": num_safe,
                "start": max(0, start_safe - 1),
            }
            if periodo_clean and periodo_clean in tbs_map:
                params_sp["tbs"] = tbs_map[periodo_clean]
            endpoint_sp = "https://serpapi.com/search.json?" + urllib.parse.urlencode(params_sp)
            req = urllib.request.Request(
                endpoint_sp,
                headers={"User-Agent": "SysFix-SearchBot-OSINT/2.9", "Accept": "application/json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=16) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                if body.get("error"):
                    modo = "erro_api"
                    aviso_api = f"SerpAPI retornou erro: {body.get('error')}"
                else:
                    info = body.get("search_information") or {}
                    total_estimado = int(str(info.get("total_results") or "0").replace(".", "").replace(",", "") or 0)
                    tempo_busca_seg = round(float(info.get("time_taken_displayed") or (time.monotonic() - t0)), 3)
                    for raw_item in body.get("organic_results") or []:
                        norm = {
                            "title": raw_item.get("title") or "",
                            "link": raw_item.get("link") or "",
                            "displayLink": raw_item.get("displayed_link") or "",
                            "snippet": raw_item.get("snippet") or "",
                            "mime": "",
                            "fileFormat": "",
                        }
                        resultados.append(self._analisar_resultado_osint(norm, dominio))
            except urllib.error.HTTPError as he:
                err_txt = ""
                try:
                    err_json = json.loads(he.read().decode("utf-8", errors="replace"))
                    err_txt = str(err_json.get("error") or "")
                except Exception:
                    err_txt = str(he)
                modo = "erro_api"
                aviso_api = f"SerpAPI retornou HTTP {he.code}: {err_txt or 'verifique sua API Key.'}"
            except Exception as exc:
                modo = "erro_api"
                aviso_api = f"Não foi possível conectar à SerpAPI: {exc}"
        else:
            params: dict[str, Any] = {
                "key": creds["api_key"],
                "cx": creds["cx"],
                "q": query_final,
                "num": num_safe,
                "start": start_safe,
                "hl": "pt-BR",
            }
            if periodo_clean:
                params["dateRestrict"] = periodo_clean
            endpoint = "https://www.googleapis.com/customsearch/v1?" + urllib.parse.urlencode(params)
            req = urllib.request.Request(
                endpoint,
                headers={"User-Agent": "SysFix-SearchBot-OSINT/2.9", "Accept": "application/json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                info = body.get("searchInformation") or {}
                total_estimado = int(str(info.get("totalResults") or "0").replace(".", "").replace(",", "") or 0)
                tempo_busca_seg = round(float(info.get("searchTime") or 0.0), 3)
                for raw_item in body.get("items") or []:
                    resultados.append(self._analisar_resultado_osint(raw_item, dominio))
            except urllib.error.HTTPError as he:
                err_txt = ""
                try:
                    err_json = json.loads(he.read().decode("utf-8", errors="replace"))
                    err_txt = str((err_json.get("error") or {}).get("message") or "")
                except Exception:
                    err_txt = str(he)
                modo = "erro_api"
                if he.code == 429:
                    aviso_api = f"Cota diária da Google Custom Search API atingida (HTTP 429). {err_txt}"
                elif he.code in {400, 401, 403}:
                    aviso_api = f"Credenciais da Google Custom Search API rejeitadas (HTTP {he.code}): {err_txt}"
                else:
                    aviso_api = f"Erro HTTP {he.code} ao consultar a Google Custom Search API: {err_txt}"
            except Exception as exc:
                modo = "erro_api"
                aviso_api = f"Não foi possível conectar à Google Custom Search API: {exc}"

        contagem_sev = {"Crítica": 0, "Alta": 0, "Média": 0, "Baixa": 0, "Informativa": 0}
        for r in resultados:
            sev = r.get("severidade") or "Informativa"
            contagem_sev[sev] = contagem_sev.get(sev, 0) + 1

        nivel_exposicao = "Baixo"
        if contagem_sev["Crítica"] > 0:
            nivel_exposicao = "Crítico"
        elif contagem_sev["Alta"] > 0:
            nivel_exposicao = "Alto"
        elif contagem_sev["Média"] > 0:
            nivel_exposicao = "Médio"

        registro = {
            "id": uuid.uuid4().hex[:12],
            "tenant_id": tid,
            "criado_em": _now_iso(),
            "actor": actor or "Operador",
            "preset": montado["preset"],
            "alvo": dominio or alvo[:160],
            "query": query_final,
            "google_url": google_url,
            "modo": modo,
            "aviso_api": aviso_api,
            "total_estimado": total_estimado,
            "tempo_busca_seg": tempo_busca_seg,
            "quantidade_retornada": len(resultados),
            "nivel_exposicao": nivel_exposicao,
            "contagem_severidade": contagem_sev,
            "resultados": resultados[:10],
            "consultas_sugeridas": consultas_sugeridas,
            "start": start_safe,
            "quantidade": num_safe,
            "periodo": periodo_clean,
        }
        self.store.upsert_item("cyber_pesquisas_google", registro, tid)
        return registro

    # ==========================================================================
    # VERIFICADOR DE E-MAIL VERDADEIRO & MONITOR DE VAZAMENTOS (HAVE I BEEN PWNED)
    # ==========================================================================

    def _resolver_hibp_api_key(self, tenant: dict[str, Any] | None) -> dict[str, Any]:
        tid = str((tenant or {}).get("id") or "default")
        try:
            saved = self.store.get_item("cyber_google_config", "hibp_config", tid)
        except Exception:
            saved = None
        if saved and str(saved.get("api_key") or "").strip():
            k = str(saved["api_key"]).strip()
            return {"api_key": k, "origem": "tenant", "configurado": True}
        env_k = str(os.getenv("HIBP_API_KEY") or "").strip()
        if env_k:
            return {"api_key": env_k, "origem": "env", "configurado": True}
        return {"api_key": "", "origem": "publico", "configurado": False}

    def obter_config_hibp(self, tenant: dict[str, Any]) -> dict[str, Any]:
        creds = self._resolver_hibp_api_key(tenant)
        k = creds["api_key"]
        preview = f"{k[:6]}…{k[-4:]}" if len(k) > 12 else ("****" if k else "")
        return {
            "configurado": creds["configurado"],
            "origem": creds["origem"],
            "api_key_preview": preview,
            "feed_publico_ativo": True,
            "referencia_url": "https://haveibeenpwned.com/",
        }

    def salvar_config_hibp(
        self,
        tenant: dict[str, Any],
        api_key: str = "",
        limpar: bool = False,
        actor: str = "",
    ) -> dict[str, Any]:
        tid = str(tenant.get("id") or "default")
        if limpar:
            self.store.delete_item("cyber_google_config", "hibp_config", tid)
            return self.obter_config_hibp(tenant)
        k = str(api_key or "").strip()
        if len(k) < 12:
            raise ValueError("Informe uma HIBP API Key válida (obtida em haveibeenpwned.com/API/Key).")
        self.store.upsert_item(
            "cyber_google_config",
            {
                "id": "hibp_config",
                "tenant_id": tid,
                "api_key": k[:220],
                "atualizado_em": _now_iso(),
                "atualizado_por": actor or "Admin",
            },
            tid,
        )
        return self.obter_config_hibp(tenant)

    @staticmethod
    def _consultar_dns_doh(nome: str, tipo_dns: str = "MX") -> list[dict[str, Any]]:
        """Consulta registros DNS reais (MX, TXT, A) via Cloudflare DoH (HTTPS)."""
        url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
            {"name": nome, "type": tipo_dns}
        )
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "SysFix-EmailVerifier/2.9",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return list(data.get("Answer") or [])
        except Exception:
            return []

    @classmethod
    def _normalizar_breach_hibp(cls, b: dict[str, Any]) -> dict[str, Any]:
        pwn_count = int(b.get("PwnCount") or 0)
        classes = [str(x) for x in (b.get("DataClasses") or [])]
        classes_low = " ".join(classes).lower()
        sev = "Média"
        if any(k in classes_low for k in ("password", "credit card", "bank", "ssn", "cpf", "financial", "auth token")):
            sev = "Crítica" if pwn_count >= 100000 else "Alta"
        elif pwn_count >= 1000000:
            sev = "Alta"
        return {
            "nome": str(b.get("Name") or b.get("Title") or "Incidente"),
            "titulo": str(b.get("Title") or b.get("Name") or "Incidente"),
            "dominio": str(b.get("Domain") or "").strip().lower(),
            "data_vazamento": str(b.get("BreachDate") or ""),
            "data_adicao": str(b.get("AddedDate") or ""),
            "contas_afetadas": pwn_count,
            "dados_expostos": classes,
            "descricao": _limpar_html_curto(b.get("Description") or "", 420),
            "verificado": bool(b.get("IsVerified", True)),
            "sensivel": bool(b.get("IsSensitive", False)),
            "severidade": sev,
            "logo_url": _url_externa_segura(b.get("LogoPath") or ""),
        }

    @classmethod
    def obter_feed_vazamentos_hibp(
        cls,
        forcar: bool = False,
        filtro: str = "",
        limite: int = 40,
    ) -> dict[str, Any]:
        """Obtém o feed em tempo real de vazamentos mundiais via API pública oficial do Have I Been Pwned."""
        agora_ts = time.time()
        raw_breaches: list[dict[str, Any]] = []
        ao_vivo = False
        atualizado_em = _now_iso()

        with _HIBP_FEED_LOCK:
            if (
                not forcar
                and _HIBP_FEED_CACHE.get("itens")
                and (agora_ts - float(_HIBP_FEED_CACHE.get("ts") or 0.0)) < 900
            ):
                raw_breaches = list(_HIBP_FEED_CACHE["itens"])
                ao_vivo = bool(_HIBP_FEED_CACHE.get("ao_vivo"))
                atualizado_em = str(_HIBP_FEED_CACHE.get("atualizado_em") or atualizado_em)

        if not raw_breaches:
            req = urllib.request.Request(
                "https://haveibeenpwned.com/api/v3/breaches",
                headers={
                    "User-Agent": "SysFix-BreachMonitor/2.9",
                    "Accept": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=14) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                if isinstance(payload, list) and payload:
                    raw_breaches = [cls._normalizar_breach_hibp(x) for x in payload if isinstance(x, dict)]
                    raw_breaches.sort(
                        key=lambda x: (x.get("data_adicao") or "", x.get("data_vazamento") or ""),
                        reverse=True,
                    )
                    ao_vivo = True
                    atualizado_em = _now_iso()
            except Exception:
                raw_breaches = [dict(x) for x in _FALLBACK_HIBP_BREACHES]
                ao_vivo = False

            with _HIBP_FEED_LOCK:
                _HIBP_FEED_CACHE["ts"] = agora_ts
                _HIBP_FEED_CACHE["itens"] = raw_breaches
                _HIBP_FEED_CACHE["ao_vivo"] = ao_vivo
                _HIBP_FEED_CACHE["atualizado_em"] = atualizado_em

        filtro_low = str(filtro or "").strip().lower()
        filtrados = raw_breaches
        if filtro_low:
            filtrados = [
                b for b in raw_breaches
                if filtro_low in (b.get("titulo") or "").lower()
                or filtro_low in (b.get("nome") or "").lower()
                or filtro_low in (b.get("dominio") or "").lower()
                or filtro_low in " ".join(b.get("dados_expostos") or []).lower()
                or filtro_low in (b.get("descricao") or "").lower()
            ]

        lim_safe = max(1, min(100, int(limite or 40)))
        total_contas_mundo = sum(int(b.get("contas_afetadas") or 0) for b in raw_breaches)
        ano_atual = str(datetime.now().year)
        no_ano_atual = sum(
            1 for b in raw_breaches
            if str(b.get("data_adicao") or "").startswith(ano_atual)
            or str(b.get("data_vazamento") or "").startswith(ano_atual)
        )

        return {
            "ao_vivo": ao_vivo,
            "fonte": "Have I Been Pwned API v3 (haveibeenpwned.com)" if ao_vivo else "Base Contingência (Servidor sem acesso ao HIBP)",
            "atualizado_em": atualizado_em,
            "total_catalogados": len(raw_breaches),
            "total_filtrados": len(filtrados),
            "total_contas_mundo": total_contas_mundo,
            "vazamentos_ano_atual": no_ano_atual,
            "itens": filtrados[:lim_safe],
        }

    def verificar_email_dominio_vazamentos(
        self,
        tenant: dict[str, Any],
        consulta: str,
        actor: str = "",
    ) -> dict[str, Any]:
        """Verifica se um e-mail é verdadeiro (sintaxe + MX/SPF/DMARC + descartável) e busca vazamentos por e-mail, domínio ou empresa no HIBP."""
        alvo_raw = str(consulta or "").strip()
        if not alvo_raw:
            raise ValueError("Informe um e-mail, domínio ou nome de empresa para verificar.")

        eh_email = "@" in alvo_raw and " " not in alvo_raw
        dominio = ""
        empresa_termo = ""
        validacao_email: dict[str, Any] = {
            "tipo_entrada": "empresa",
            "sintaxe_valida": None,
            "descartavel": False,
            "sugestao_typo": "",
            "mx_ativos": [],
            "spf_encontrado": False,
            "dmarc_encontrado": False,
            "veredito": "Consulta por Empresa / Marca",
            "confiabilidade": "Informativa",
            "detalhes": [],
        }

        if eh_email:
            validacao_email["tipo_entrada"] = "email"
            email_norm = alvo_raw.lower()
            rx_ok = bool(re.match(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$", email_norm))
            validacao_email["sintaxe_valida"] = rx_ok
            partes_em = email_norm.split("@", 1)
            local_part, dominio = partes_em[0], partes_em[1]
            empresa_termo = dominio.split(".")[0] if "." in dominio else dominio

            if not rx_ok:
                validacao_email["veredito"] = "E-mail Inválido (Formato Incorreto)"
                validacao_email["confiabilidade"] = "Inválido"
                validacao_email["detalhes"].append("A sintaxe do endereço de e-mail não segue o padrão RFC 5322.")
            else:
                if dominio in _DISPOSABLE_EMAIL_DOMAINS:
                    validacao_email["descartavel"] = True
                    validacao_email["detalhes"].append(f"O domínio '{dominio}' pertence a provedor de e-mail temporário/descartável.")
                if dominio in _TYPO_EMAIL_DOMAINS:
                    validacao_email["sugestao_typo"] = f"{local_part}@{_TYPO_EMAIL_DOMAINS[dominio]}"
                    validacao_email["detalhes"].append(f"Possível erro de digitação detectado. Você quis dizer {validacao_email['sugestao_typo']}?")

                mx_ans = self._consultar_dns_doh(dominio, "MX")
                mx_hosts = [str(a.get("data") or "").strip() for a in mx_ans if a.get("data")]
                validacao_email["mx_ativos"] = mx_hosts[:6]

                txt_ans = self._consultar_dns_doh(dominio, "TXT")
                txt_vals = [str(a.get("data") or "").lower() for a in txt_ans]
                validacao_email["spf_encontrado"] = any("v=spf1" in t for t in txt_vals)

                dmarc_ans = self._consultar_dns_doh(f"_dmarc.{dominio}", "TXT")
                dmarc_vals = [str(a.get("data") or "").lower() for a in dmarc_ans]
                validacao_email["dmarc_encontrado"] = any("v=dmarc1" in t for t in dmarc_vals)

                if validacao_email["descartavel"]:
                    validacao_email["veredito"] = "E-mail Descartável / Temporário"
                    validacao_email["confiabilidade"] = "Suspeito"
                elif mx_hosts:
                    validacao_email["detalhes"].append(f"{len(mx_hosts)} servidor(es) MX ativo(s) encontrado(s) — o domínio recebe e-mails reais.")
                    if validacao_email["spf_encontrado"] and validacao_email["dmarc_encontrado"]:
                        validacao_email["veredito"] = "E-mail Verdadeiro / Domínio Autêntico (MX + SPF + DMARC)"
                        validacao_email["confiabilidade"] = "Alta"
                    else:
                        validacao_email["veredito"] = "E-mail Provavelmente Verdadeiro (MX Ativo)"
                        validacao_email["confiabilidade"] = "Média"
                        if not validacao_email["spf_encontrado"]:
                            validacao_email["detalhes"].append("Aviso: registro SPF ausente no domínio.")
                        if not validacao_email["dmarc_encontrado"]:
                            validacao_email["detalhes"].append("Aviso: registro DMARC ausente no domínio.")
                else:
                    validacao_email["veredito"] = "Domínio Sem Servidor de E-mail (Sem MX)"
                    validacao_email["confiabilidade"] = "Inválido"
                    validacao_email["detalhes"].append("Nenhum registro MX encontrado no DNS — este endereço provavelmente não existe ou não recebe mensagens.")
        else:
            dom_extraido = self._extrair_dominio_osint(alvo_raw)
            if "." in dom_extraido and " " not in alvo_raw:
                dominio = dom_extraido[4:] if dom_extraido.startswith("www.") else dom_extraido
                empresa_termo = dominio.split(".")[0]
                validacao_email["tipo_entrada"] = "dominio"
                mx_ans = self._consultar_dns_doh(dominio, "MX")
                mx_hosts = [str(a.get("data") or "").strip() for a in mx_ans if a.get("data")]
                validacao_email["mx_ativos"] = mx_hosts[:6]
                txt_ans = self._consultar_dns_doh(dominio, "TXT")
                validacao_email["spf_encontrado"] = any("v=spf1" in str(a.get("data") or "").lower() for a in txt_ans)
                dmarc_ans = self._consultar_dns_doh(f"_dmarc.{dominio}", "TXT")
                validacao_email["dmarc_encontrado"] = any("v=dmarc1" in str(a.get("data") or "").lower() for a in dmarc_ans)
                validacao_email["veredito"] = f"Domínio Ativo ({len(mx_hosts)} MX)" if mx_hosts else "Domínio sem MX ativo"
                validacao_email["confiabilidade"] = "Alta" if (mx_hosts and validacao_email["spf_encontrado"]) else "Média"
            else:
                empresa_termo = alvo_raw.lower()

        # 1. Consulta na base pública completa do HIBP (/api/v3/breaches) por domínio e empresa
        # IMPORTANTE: quando a entrada é um e-mail de webmail público (gmail, hotmail, outlook, yahoo, etc.),
        # NÃO associar vazamentos genéricos do provedor à conta individual do usuário!
        eh_webmail_publico = bool(eh_email and dominio in _PUBLIC_WEBMAIL_DOMAINS)
        vazamentos_dominio_empresa: list[dict[str, Any]] = []
        if not eh_webmail_publico:
            feed = self.obter_feed_vazamentos_hibp(forcar=False, filtro="", limite=100)
            with _HIBP_FEED_LOCK:
                base_completa = list(_HIBP_FEED_CACHE.get("itens") or feed.get("itens") or [])

            vistos: set[str] = set()
            for b in base_completa:
                b_dom = (b.get("dominio") or "").lower()
                b_tit = (b.get("titulo") or "").lower()
                b_nom = (b.get("nome") or "").lower()
                if eh_email:
                    # Para e-mail corporativo, exige correspondência exata de domínio (evita falsos positivos por substring)
                    match_dom = bool(dominio and b_dom and (b_dom == dominio or dominio.endswith("." + b_dom)))
                    match_emp = False
                else:
                    match_dom = bool(dominio and b_dom and (b_dom == dominio or dominio.endswith("." + b_dom) or b_dom.endswith("." + dominio)))
                    match_emp = bool(empresa_termo and len(empresa_termo) >= 3 and (empresa_termo == b_nom or empresa_termo in b_tit or (not dominio and empresa_termo in b_dom)))
                if (match_dom or match_emp) and b["nome"] not in vistos:
                    vistos.add(b["nome"])
                    vazamentos_dominio_empresa.append(b)

        # 2. Se for e-mail e houver HIBP API Key configurada, consulta conta individual oficial no HIBP v3
        creds_hibp = self._resolver_hibp_api_key(tenant)
        vazamentos_conta_email: list[dict[str, Any]] = []
        status_hibp_conta = "nao_aplicavel"
        aviso_hibp = ""

        if eh_email:
            if not creds_hibp["configurado"]:
                status_hibp_conta = "chave_opcional"
                aviso_hibp = (
                    "Consulta individual gratuita executada via XposedOrNot + validação DNS real (MX/SPF/DMARC). "
                    "Para cruzar também com a API privada de contas do HIBP, configure sua HIBP API Key (opcional) ou clique em 'Abrir no Have I Been Pwned'."
                )
            else:
                url_acc = (
                    "https://haveibeenpwned.com/api/v3/breachedaccount/"
                    + urllib.parse.quote(alvo_raw.lower(), safe="")
                    + "?truncateResponse=false"
                )
                req = urllib.request.Request(
                    url_acc,
                    headers={
                        "hibp-api-key": creds_hibp["api_key"],
                        "User-Agent": "SysFix-BreachMonitor/2.9",
                        "Accept": "application/json",
                    },
                )
                try:
                    with urllib.request.urlopen(req, timeout=12) as resp:
                        raw_list = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if isinstance(raw_list, list):
                        vazamentos_conta_email = [self._normalizar_breach_hibp(x) for x in raw_list if isinstance(x, dict)]
                    status_hibp_conta = "vazado" if vazamentos_conta_email else "limpo"
                except urllib.error.HTTPError as he:
                    if he.code == 404:
                        status_hibp_conta = "limpo"
                    elif he.code in {401, 403}:
                        status_hibp_conta = "erro_chave"
                        aviso_hibp = f"HIBP API Key rejeitada (HTTP {he.code}). Verifique se sua assinatura em haveibeenpwned.com/API/Key está ativa."
                    elif he.code == 429:
                        status_hibp_conta = "rate_limit"
                        aviso_hibp = "Limite de requisições por minuto da API HIBP atingido (HTTP 429). Aguarde alguns segundos e tente novamente."
                    else:
                        status_hibp_conta = "erro"
                        aviso_hibp = f"HIBP retornou HTTP {he.code} ao consultar a conta."
                except Exception as exc:
                    status_hibp_conta = "erro"
                    aviso_hibp = f"Falha ao conectar à API HIBP: {exc}"

        # 3. Se for e-mail: consulta gratuita XposedOrNot (breach-analytics + fallback check-email) + Hunter.io Email Verifier
        xposedornot_breaches: list[str] = []
        xposedornot_detalhes: list[dict[str, Any]] = []
        xposedornot_status = "nao_aplicavel"
        xposedornot_erro = ""
        hunter_verifier: dict[str, Any] | None = None

        if eh_email:
            email_q = urllib.parse.quote(alvo_raw.lower(), safe="")
            # 3a. Tenta breach-analytics (traz detalhes completos específicos deste e-mail)
            try:
                xon_ana_url = f"https://api.xposedornot.com/v1/breach-analytics?email={email_q}"
                req_ana = urllib.request.Request(
                    xon_ana_url,
                    headers={"User-Agent": "SysFix-BreachMonitor/2.9", "Accept": "application/json"},
                )
                with urllib.request.urlopen(req_ana, timeout=12) as resp_ana:
                    ana_body = json.loads(resp_ana.read().decode("utf-8", errors="replace"))
                exposed = ana_body.get("ExposedBreaches")
                if isinstance(exposed, dict) and isinstance(exposed.get("breaches_details"), list):
                    for bd in exposed["breaches_details"][:40]:
                        if not isinstance(bd, dict):
                            continue
                        nome_b = str(bd.get("breach") or "Incidente").strip()
                        xposedornot_breaches.append(nome_b)
                        dados_raw = str(bd.get("xposed_data") or "")
                        dados_list = [x.strip() for x in re.split(r"[;,]+", dados_raw) if x.strip()]
                        dados_low = dados_raw.lower()
                        sev_b = "Crítica" if any(k in dados_low for k in ("password", "credit", "bank", "financial")) else "Alta"
                        try:
                            recs = int(str(bd.get("xposed_records") or "0").replace(",", "").replace(".", ""))
                        except ValueError:
                            recs = 0
                        xposedornot_detalhes.append({
                            "nome": nome_b,
                            "titulo": nome_b,
                            "dominio": str(bd.get("domain") or "").strip().lower(),
                            "data_vazamento": str(bd.get("xposed_date") or "-"),
                            "contas_afetadas": recs,
                            "dados_expostos": dados_list,
                            "descricao": _limpar_html_curto(bd.get("details") or "", 360),
                            "severidade": sev_b,
                            "fonte": "XposedOrNot",
                        })
                    xposedornot_status = "vazado" if xposedornot_breaches else "limpo"
                else:
                    # Sem ExposedBreaches -> conta limpa neste endpoint
                    xposedornot_status = "limpo"
            except urllib.error.HTTPError as he_ana:
                if he_ana.code == 404:
                    xposedornot_status = "limpo"
                else:
                    # Fallback para check-email
                    try:
                        xon_url = f"https://api.xposedornot.com/v1/check-email/{email_q}"
                        req_xon = urllib.request.Request(
                            xon_url,
                            headers={"User-Agent": "SysFix-BreachMonitor/2.9", "Accept": "application/json"},
                        )
                        with urllib.request.urlopen(req_xon, timeout=10) as resp_xon:
                            xon_body = json.loads(resp_xon.read().decode("utf-8", errors="replace"))
                        breaches_field = xon_body.get("breaches")
                        if isinstance(breaches_field, list) and breaches_field:
                            first_el = breaches_field[0]
                            raw_names = first_el if isinstance(first_el, list) else breaches_field
                            xposedornot_breaches = [str(x) for x in raw_names if x][:40]
                            xposedornot_status = "vazado" if xposedornot_breaches else "limpo"
                        else:
                            xposedornot_status = "limpo"
                    except urllib.error.HTTPError as he_xon:
                        xposedornot_status = "limpo" if he_xon.code == 404 else f"http_{he_xon.code}"
                        if he_xon.code != 404:
                            xposedornot_erro = f"XposedOrNot retornou HTTP {he_xon.code}."
                    except Exception as exc_x2:
                        xposedornot_status = "indisponivel"
                        xposedornot_erro = f"XposedOrNot temporariamente indisponível ({exc_x2})."
            except Exception as exc_ana:
                xposedornot_status = "indisponivel"
                xposedornot_erro = f"XposedOrNot temporariamente indisponível ({exc_ana})."

            # 3b. Hunter.io Email Verifier (se configurado)
            creds_hunter = self._resolver_hunter_api_key(tenant)
            if creds_hunter["configurado"]:
                try:
                    hv_url = "https://api.hunter.io/v2/email-verifier?" + urllib.parse.urlencode(
                        {"email": alvo_raw.lower(), "api_key": creds_hunter["api_key"]}
                    )
                    req_hv = urllib.request.Request(
                        hv_url,
                        headers={"User-Agent": "SysFix-EmailVerifier/2.9", "Accept": "application/json"},
                    )
                    with urllib.request.urlopen(req_hv, timeout=12) as resp_hv:
                        hv_body = json.loads(resp_hv.read().decode("utf-8", errors="replace"))
                    hd = hv_body.get("data") or {}
                    hunter_verifier = {
                        "status": str(hd.get("status") or ""),
                        "result": str(hd.get("result") or ""),
                        "score": int(hd.get("score") or 0),
                        "smtp_check": bool(hd.get("smtp_check")),
                        "mx_records": bool(hd.get("mx_records")),
                        "webmail": bool(hd.get("webmail")),
                        "disposable": bool(hd.get("disposable")),
                        "accept_all": bool(hd.get("accept_all")),
                    }
                except Exception as exc_hv:
                    hunter_verifier = {"erro": str(exc_hv)}

        # Consolida vazamentos da conta individual (HIBP privado + XposedOrNot detalhado, sem duplicar)
        vazamentos_individuais: list[dict[str, Any]] = list(vazamentos_conta_email)
        nomes_indiv = {(x.get("nome") or "").lower() for x in vazamentos_individuais}
        for xd in xposedornot_detalhes:
            if (xd.get("nome") or "").lower() not in nomes_indiv:
                nomes_indiv.add((xd.get("nome") or "").lower())
                vazamentos_individuais.append(xd)

        if eh_email:
            total_vaz = max(len(vazamentos_individuais), len(xposedornot_breaches))
            nivel_risco = "Baixo"
            if total_vaz > 0:
                nivel_risco = "Crítico"
            elif vazamentos_dominio_empresa:
                nivel_risco = "Médio"
            elif validacao_email.get("confiabilidade") in {"Inválido", "Suspeito"}:
                nivel_risco = "Médio"
        else:
            total_vaz = len(vazamentos_dominio_empresa)
            nivel_risco = "Alto" if total_vaz > 0 else "Baixo"

        recomendacoes: list[str] = []
        if total_vaz > 0 or vazamentos_dominio_empresa:
            recomendacoes.append("Altere imediatamente senhas associadas a este e-mail/domínio e nunca reutilize a mesma senha em serviços diferentes.")
            recomendacoes.append("Ative autenticação em dois fatores (2FA / TOTP) em todas as contas afetadas.")
            recomendacoes.append("Avalie comunicação preventiva contra phishing direcionado usando os dados expostos (LGPD).")
        else:
            recomendacoes.append("Nenhum vazamento encontrado na base consultada para este alvo. Mantenha 2FA ativo e monitore periodicamente.")

        return {
            "consulta": alvo_raw,
            "eh_email": eh_email,
            "eh_webmail_publico": eh_webmail_publico,
            "dominio": dominio,
            "empresa_termo": empresa_termo,
            "verificado_em": _now_iso(),
            "actor": actor or "Operador",
            "validacao_email": validacao_email,
            "status_hibp_conta": status_hibp_conta,
            "aviso_hibp": aviso_hibp,
            "hibp_key_ativa": creds_hibp["configurado"],
            "hibp_url": f"https://haveibeenpwned.com/account/{urllib.parse.quote(alvo_raw)}" if eh_email else "https://haveibeenpwned.com/PwnedWebsites",
            "vazamentos_conta_email": vazamentos_individuais,
            "vazamentos_dominio_empresa": vazamentos_dominio_empresa,
            "xposedornot_status": xposedornot_status,
            "xposedornot_erro": xposedornot_erro,
            "xposedornot_breaches": xposedornot_breaches,
            "hunter_verifier": hunter_verifier,
            "total_vazamentos": total_vaz,
            "nivel_risco": nivel_risco,
            "recomendacoes": recomendacoes,
        }

    # ==========================================================================
    # OSINT PASSIVO DE DOMÍNIO (ESTILO THEHARVESTER: CRT.SH + DNS + HUNTER.IO)
    # ==========================================================================

    def _resolver_hunter_api_key(self, tenant: dict[str, Any] | None) -> dict[str, Any]:
        tid = str((tenant or {}).get("id") or "default")
        try:
            saved = self.store.get_item("cyber_google_config", "hunter_config", tid)
        except Exception:
            saved = None
        if saved and str(saved.get("api_key") or "").strip():
            return {"api_key": str(saved["api_key"]).strip(), "origem": "tenant", "configurado": True}
        env_k = str(os.getenv("HUNTER_API_KEY") or "").strip()
        if env_k:
            return {"api_key": env_k, "origem": "env", "configurado": True}
        return {"api_key": "", "origem": "nao_configurado", "configurado": False}

    def obter_config_hunter(self, tenant: dict[str, Any]) -> dict[str, Any]:
        creds = self._resolver_hunter_api_key(tenant)
        k = creds["api_key"]
        preview = f"{k[:6]}…{k[-4:]}" if len(k) > 12 else ("****" if k else "")
        return {
            "configurado": creds["configurado"],
            "origem": creds["origem"],
            "api_key_preview": preview,
        }

    def salvar_config_hunter(
        self,
        tenant: dict[str, Any],
        api_key: str = "",
        limpar: bool = False,
        actor: str = "",
    ) -> dict[str, Any]:
        tid = str(tenant.get("id") or "default")
        if limpar:
            self.store.delete_item("cyber_google_config", "hunter_config", tid)
            return self.obter_config_hunter(tenant)
        k = str(api_key or "").strip()
        if len(k) < 12:
            raise ValueError("Informe uma Hunter.io API Key válida (obtida em hunter.io/api-keys).")
        self.store.upsert_item(
            "cyber_google_config",
            {
                "id": "hunter_config",
                "tenant_id": tid,
                "api_key": k[:220],
                "atualizado_em": _now_iso(),
                "atualizado_por": actor or "Admin",
            },
            tid,
        )
        return self.obter_config_hunter(tenant)

    def executar_osint_dominio_harvester(
        self,
        tenant: dict[str, Any],
        dominio_raw: str,
        usar_hunter: bool = True,
        actor: str = "",
    ) -> dict[str, Any]:
        """OSINT passivo defensivo inspirado no theHarvester: Certificate Transparency (crt.sh), DNS completo e Hunter.io Domain Search."""
        dominio = self._extrair_dominio_osint(dominio_raw)
        if not dominio or "." not in dominio or dominio.startswith("*"):
            raise ValueError("Informe um domínio válido (ex: empresa.com.br).")
        if dominio.startswith("www."):
            dominio = dominio[4:]

        # 1. DNS Completo em paralelo (A, AAAA, MX, NS, TXT, SOA)
        dns_tipos = ("A", "AAAA", "MX", "NS", "TXT", "SOA")
        dns_res: dict[str, list[str]] = {t: [] for t in dns_tipos}

        def _fetch_dns(tp: str) -> tuple[str, list[str]]:
            ans = self._consultar_dns_doh(dominio, tp)
            return tp, [str(a.get("data") or "").strip().strip('"') for a in ans if a.get("data")][:15]

        # 2. Certificate Transparency (crt.sh) — subdomínios públicos passivos
        def _fetch_crtsh() -> tuple[list[str], str]:
            url_crt = f"https://crt.sh/?q=%25.{urllib.parse.quote(dominio)}&output=json"
            req_crt = urllib.request.Request(
                url_crt,
                headers={"User-Agent": "SysFix-OSINT-Harvester/2.9", "Accept": "application/json"},
            )
            try:
                with urllib.request.urlopen(req_crt, timeout=14) as resp:
                    raw = json.loads(resp.read().decode("utf-8", errors="replace"))
                subs: set[str] = set()
                if isinstance(raw, list):
                    for entry in raw[:500]:
                        nv = str(entry.get("name_value") or "")
                        for line in nv.splitlines():
                            h = line.strip().lower().lstrip("*.")
                            if h and (h == dominio or h.endswith("." + dominio)) and re.match(r"^[a-z0-9.\-]+$", h):
                                subs.add(h)
                return sorted(subs)[:100], "ok"
            except Exception as exc_crt:
                return [], f"Indisponível no momento ({exc_crt})"

        # 3. Hunter.io Domain Search (quando configurado)
        creds_hunter = self._resolver_hunter_api_key(tenant)

        def _fetch_hunter() -> dict[str, Any]:
            if not usar_hunter or not creds_hunter["configurado"]:
                return {"ativo": False, "motivo": "Configure sua Hunter.io API Key (plano gratuito: 25 buscas/mês em hunter.io) para listar e-mails corporativos públicos e padrão da empresa."}
            url_h = "https://api.hunter.io/v2/domain-search?" + urllib.parse.urlencode(
                {"domain": dominio, "api_key": creds_hunter["api_key"], "limit": 20}
            )
            req_h = urllib.request.Request(
                url_h,
                headers={"User-Agent": "SysFix-OSINT-Harvester/2.9", "Accept": "application/json"},
            )
            try:
                with urllib.request.urlopen(req_h, timeout=14) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                hd = body.get("data") or {}
                emails_out = []
                for em in (hd.get("emails") or [])[:20]:
                    emails_out.append({
                        "email": str(em.get("value") or ""),
                        "tipo": str(em.get("type") or ""),
                        "confianca": int(em.get("confidence") or 0),
                        "nome": f"{em.get('first_name') or ''} {em.get('last_name') or ''}".strip(),
                        "cargo": str(em.get("position") or ""),
                        "departamento": str(em.get("department") or ""),
                        "fontes": len(em.get("sources") or []),
                    })
                return {
                    "ativo": True,
                    "organizacao": str(hd.get("organization") or ""),
                    "padrao_email": str(hd.get("pattern") or ""),
                    "pais": str(hd.get("country") or ""),
                    "total_encontrados": int((body.get("meta") or {}).get("results") or len(emails_out)),
                    "emails": emails_out,
                }
            except urllib.error.HTTPError as he_h:
                return {"ativo": False, "erro": f"Hunter.io retornou HTTP {he_h.code}. Verifique sua API Key ou cota mensal."}
            except Exception as exc_h:
                return {"ativo": False, "erro": f"Falha ao consultar Hunter.io: {exc_h}"}

        subdominios: list[str] = []
        crt_status = "ok"
        hunter_data: dict[str, Any] = {}
        dmarc_records: list[str] = []

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs_dns = [pool.submit(_fetch_dns, t) for t in dns_tipos]
            fut_dmarc = pool.submit(lambda: [str(a.get("data") or "").strip().strip('"') for a in self._consultar_dns_doh(f"_dmarc.{dominio}", "TXT") if a.get("data")])
            fut_crt = pool.submit(_fetch_crtsh)
            fut_hunter = pool.submit(_fetch_hunter)

            for f in futs_dns:
                tp, vals = f.result()
                dns_res[tp] = vals
            dmarc_records = fut_dmarc.result()
            subdominios, crt_status = fut_crt.result()
            hunter_data = fut_hunter.result()

        spf_ok = any("v=spf1" in t.lower() for t in dns_res["TXT"])
        dmarc_ok = any("v=dmarc1" in t.lower() for t in dmarc_records)

        # Cruza também vazamentos públicos do domínio no HIBP
        feed = self.obter_feed_vazamentos_hibp(forcar=False, filtro=dominio, limite=10)
        vazamentos_dom = [
            b for b in (feed.get("itens") or [])
            if b.get("dominio") and (b["dominio"] == dominio or dominio.endswith("." + b["dominio"]))
        ]

        recomendacoes: list[str] = []
        if len(subdominios) > 10:
            recomendacoes.append(f"Foram encontrados {len(subdominios)} subdomínios em certificados públicos (crt.sh). Revise ambientes de homologação/teste para evitar exposição indevida.")
        if not spf_ok or not dmarc_ok:
            recomendacoes.append("Configure registros SPF e DMARC (`p=quarantine` ou `p=reject`) para impedir spoofing de e-mails usando seu domínio.")
        if hunter_data.get("emails"):
            recomendacoes.append(f"Hunter.io identificou {len(hunter_data['emails'])} e-mail(s) corporativo(s) público(s) (padrão: {hunter_data.get('padrao_email') or 'N/A'}). Reforce treinamento anti-phishing e 2FA nessas contas.")
        if vazamentos_dom:
            recomendacoes.append(f"Atenção: {len(vazamentos_dom)} incidente(s) de vazamento associado(s) ao domínio no HIBP. Audite senhas e acessos imediatamente.")
        if not recomendacoes:
            recomendacoes.append("Superfície pública mapeada sem alertas críticos imediatos. Mantenha monitoramento periódico de subdomínios e DNS.")

        return {
            "dominio": dominio,
            "coletado_em": _now_iso(),
            "actor": actor or "Operador",
            "fontes_utilizadas": [
                "Certificate Transparency (crt.sh)",
                "DNS-over-HTTPS (A, AAAA, MX, NS, TXT, SOA, DMARC)",
                "Have I Been Pwned (Base Pública)",
                "Hunter.io API v2" if hunter_data.get("ativo") else "Hunter.io (Opcional — Não configurado)",
            ],
            "subdominios": subdominios,
            "total_subdominios": len(subdominios),
            "crt_status": crt_status,
            "dns": dns_res,
            "dmarc": dmarc_records,
            "spf_ativo": spf_ok,
            "dmarc_ativo": dmarc_ok,
            "hunter": hunter_data,
            "vazamentos_hibp": vazamentos_dom,
            "recomendacoes": recomendacoes,
        }

    # ==========================================================================
    # WAYBACK MACHINE (WEB.ARCHIVE.ORG — HISTÓRICO DE URLS & SNAPSHOTS)
    # ==========================================================================

    def consultar_wayback_archive(
        self,
        alvo_raw: str,
        filtro_ext: str = "",
        limite: int = 80,
        apenas_200: bool = False,
        actor: str = "",
    ) -> dict[str, Any]:
        """Consulta a API pública oficial do web.archive.org (Wayback CDX) para mapear URLs históricas e snapshots."""
        bruto = str(alvo_raw or "").strip()
        if not bruto:
            raise ValueError("Informe um domínio ou link completo para consultar no web.archive.org.")

        tem_caminho = False
        if "://" in bruto:
            parsed = urllib.parse.urlparse(bruto)
            host = (parsed.hostname or "").strip().lower()
            tem_caminho = bool(parsed.path and parsed.path not in {"", "/"})
            alvo_cdx = bruto if tem_caminho else host
        else:
            if "/" in bruto:
                host = bruto.split("/", 1)[0].strip().lower()
                tem_caminho = bool(bruto.split("/", 1)[1].strip())
                alvo_cdx = bruto if tem_caminho else host
            else:
                host = self._extrair_dominio_osint(bruto)
                alvo_cdx = host

        if not host or "." not in host:
            raise ValueError("Domínio ou URL inválido. Exemplo: empresa.com.br ou https://empresa.com.br/pagina")

        lim_safe = max(10, min(200, int(limite or 80)))
        params: list[tuple[str, str]] = [
            ("url", alvo_cdx if tem_caminho else f"{host}/*"),
            ("output", "json"),
            ("fl", "timestamp,original,mimetype,statuscode,length"),
            ("collapse", "timestamp:6" if tem_caminho else "urlkey"),
            ("limit", str(lim_safe)),
        ]
        if apenas_200:
            params.append(("filter", "statuscode:200"))

        filtro_key = str(filtro_ext or "").strip().lower()
        if filtro_key == "docs":
            params.append(("filter", r"original:.*\.(pdf|docx?|xlsx?|pptx?|csv|txt)(\?.*)?$"))
        elif filtro_key == "apis":
            params.append(("filter", r"original:.*(/api/|swagger|graphql|\.json(\?.*)?$|\.xml(\?.*)?$)"))
        elif filtro_key == "admin":
            params.append(("filter", r"original:.*(/admin|/login|/painel|/dashboard|/wp-admin|/manager)"))
        elif filtro_key == "backups":
            params.append(("filter", r"original:.*\.(bak|old|sql|zip|tar|gz|env|log|conf|ini)(\?.*)?$"))
        elif filtro_key:
            safe_kw = re.sub(r"[^a-z0-9._/\-]", "", filtro_key)[:60]
            if safe_kw:
                params.append(("filter", f"original:.*{re.escape(safe_kw)}.*"))

        cdx_url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            cdx_url,
            headers={"User-Agent": "SysFix-WaybackOSINT/2.9", "Accept": "application/json"},
        )

        itens: list[dict[str, Any]] = []
        aviso = ""
        try:
            with urllib.request.urlopen(req, timeout=18) as resp:
                rows = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(rows, list) and len(rows) > 1:
                for row in rows[1:]:
                    if not isinstance(row, list) or len(row) < 5:
                        continue
                    ts = str(row[0] or "")
                    orig = str(row[1] or "")
                    mime = str(row[2] or "")
                    st_code = str(row[3] or "-")
                    length = str(row[4] or "0")

                    data_br = f"{ts[6:8]}/{ts[4:6]}/{ts[0:4]}" if len(ts) >= 8 else ts
                    ano = ts[:4] if len(ts) >= 4 else ""
                    wb_link = f"https://web.archive.org/web/{ts}/{orig}"

                    low = orig.lower()
                    sev = "Informativa"
                    cat = "Página Histórica"
                    if re.search(r"\.(env|sql|bak|old|dump|key|zip|tar|gz|htpasswd)(\?|$)", low):
                        sev = "Crítica"
                        cat = "Backup / Arquivo Sensível Arquivado"
                    elif any(k in low for k in ("/admin", "/wp-admin", "/login", "/painel", "/dashboard", "/cpanel", "/phpmyadmin")):
                        sev = "Média"
                        cat = "Painel / Login Histórico"
                    elif re.search(r"\.(pdf|docx?|xlsx?|pptx?|csv)(\?|$)", low) or "pdf" in mime.lower():
                        sev = "Média"
                        cat = "Documento Público Arquivado"
                    elif any(k in low for k in ("/api/", "swagger", "graphql", ".json", ".xml")) or "json" in mime.lower():
                        sev = "Baixa"
                        cat = "API / Endpoint Histórico"

                    itens.append({
                        "timestamp": ts,
                        "ano": ano,
                        "data_br": data_br,
                        "original": orig,
                        "wayback_url": wb_link,
                        "mimetype": mime,
                        "statuscode": st_code,
                        "length": length,
                        "severidade": sev,
                        "categoria": cat,
                    })
        except urllib.error.HTTPError as he:
            aviso = f"web.archive.org retornou HTTP {he.code}. O Wayback Machine pode estar temporariamente lento; tente novamente."
        except Exception as exc:
            aviso = f"Não foi possível consultar o web.archive.org agora: {exc}"

        itens.sort(key=lambda x: x["timestamp"], reverse=True)
        anos = sorted({x["ano"] for x in itens if x.get("ano") and x["ano"].isdigit()})
        alertas = sum(1 for x in itens if x["severidade"] in {"Crítica", "Alta", "Média"})

        return {
            "alvo": alvo_cdx,
            "dominio": host,
            "modo_busca": "url_especifica" if tem_caminho else "dominio_completo",
            "coletado_em": _now_iso(),
            "actor": actor or "Operador",
            "total_encontrados": len(itens),
            "primeiro_ano": anos[0] if anos else "-",
            "ultimo_ano": anos[-1] if anos else "-",
            "total_alertas": alertas,
            "calendario_url": f"https://web.archive.org/web/*/{alvo_cdx}",
            "aviso": aviso,
            "itens": itens,
        }


_HIBP_FEED_LOCK = threading.Lock()
_HIBP_FEED_CACHE: dict[str, Any] = {"ts": 0.0, "itens": [], "ao_vivo": False, "atualizado_em": ""}

_DISPOSABLE_EMAIL_DOMAINS: set[str] = {
    "tempmail.com", "temp-mail.org", "10minutemail.com", "guerrillamail.com",
    "mailinator.com", "yopmail.com", "sharklasers.com", "trashmail.com",
    "getnada.com", "dispostable.com", "maildrop.cc", "mohmal.com",
    "throwawaymail.com", "fakeinbox.com", "mintemail.com", "mytemp.email",
}

_PUBLIC_WEBMAIL_DOMAINS: set[str] = {
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.com.br",
    "outlook.com", "outlook.com.br", "live.com", "live.com.br", "msn.com",
    "yahoo.com", "yahoo.com.br", "ymail.com", "icloud.com", "me.com", "mac.com",
    "uol.com.br", "bol.com.br", "terra.com.br", "ig.com.br", "globo.com",
    "globomail.com", "r7.com", "zipmail.com.br", "proton.me", "protonmail.com",
    "aol.com", "zoho.com", "gmx.com", "gmx.net", "mail.com", "yandex.com",
}

_TYPO_EMAIL_DOMAINS: dict[str, str] = {
    "gmial.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gmail.com.br": "gmail.com",
    "hotmial.com": "hotmail.com",
    "hotmal.com": "hotmail.com",
    "outlok.com": "outlook.com",
    "yaho.com": "yahoo.com",
}

_FALLBACK_HIBP_BREACHES: list[dict[str, Any]] = [
    {
        "nome": "NationalPublicData",
        "titulo": "National Public Data",
        "dominio": "nationalpublicdata.com",
        "data_vazamento": "2024-04-08",
        "data_adicao": "2024-08-15T00:00:00Z",
        "contas_afetadas": 134000000,
        "dados_expostos": ["Email addresses", "Names", "Physical addresses", "Social security numbers"],
        "descricao": "Exposição massiva de registros de verificação de antecedentes contendo nomes, endereços e identificadores.",
        "verificado": True,
        "sensivel": False,
        "severidade": "Crítica",
        "logo_url": "",
    },
    {
        "nome": "Trello",
        "titulo": "Trello",
        "dominio": "trello.com",
        "data_vazamento": "2024-01-16",
        "data_adicao": "2024-01-21T00:00:00Z",
        "contas_afetadas": 15115516,
        "dados_expostos": ["Email addresses", "Names", "Usernames"],
        "descricao": "Coleta via API pública associando 15 milhões de e-mails a perfis públicos da plataforma.",
        "verificado": True,
        "sensivel": False,
        "severidade": "Alta",
        "logo_url": "",
    },
    {
        "nome": "Canva",
        "titulo": "Canva",
        "dominio": "canva.com",
        "data_vazamento": "2019-05-24",
        "data_adicao": "2020-01-17T00:00:00Z",
        "contas_afetadas": 137272116,
        "dados_expostos": ["Email addresses", "Geographic locations", "Names", "Passwords", "Usernames"],
        "descricao": "Incidente de segurança envolvendo exposição de credenciais e dados cadastrais de contas.",
        "verificado": True,
        "sensivel": False,
        "severidade": "Crítica",
        "logo_url": "",
    },
]


GOOGLE_OSINT_PRESETS: list[dict[str, str]] = [
    {
        "id": "livre",
        "nome": "🔎 Pesquisa Livre / Todos os Argumentos",
        "descricao": "Combine livremente site:, inurl:, intitle:, intext:, filetype:, frase exata e exclusões (-).",
    },
    {
        "id": "paginas_indexadas",
        "nome": "🌐 Páginas Indexadas do Domínio",
        "descricao": "Lista páginas públicas indexadas pelo Google para mapear a superfície web do sistema.",
    },
    {
        "id": "subdominios",
        "nome": "🧭 Descoberta de Subdomínios Indexados",
        "descricao": "Busca subdomínios indexados (ex.: homolog, api, portal, dev) excluindo www.",
    },
    {
        "id": "documentos_publicos",
        "nome": "📄 Documentos Públicos (PDF/DOCX/XLSX/CSV)",
        "descricao": "Audita documentos e planilhas expostos na busca para revisão de privacidade e LGPD.",
    },
    {
        "id": "paineis_login",
        "nome": "🔐 Painéis Admin, Login & Portais",
        "descricao": "Identifica páginas de login, admin e dashboards indexados que deveriam estar restritos.",
    },
    {
        "id": "diretorios_abertos",
        "nome": "📂 Diretórios Abertos (Index Of)",
        "descricao": "Detecta listagens abertas de diretórios web (`intitle:\"index of\"`).",
    },
    {
        "id": "arquivos_config_backup",
        "nome": "⚠️ Backups, Logs & Arquivos de Config",
        "descricao": "Verifica exposição acidental de .env, .bak, .sql, .log, .conf ou .xml no índice público.",
    },
    {
        "id": "apis_endpoints",
        "nome": "⚡ APIs, Swagger & Endpoints Públicos",
        "descricao": "Localiza rotas /api, Swagger, GraphQL e arquivos JSON indexados publicamente.",
    },
    {
        "id": "erros_tecnologias",
        "nome": "🐞 Erros de Servidor & Fingerprinting",
        "descricao": "Procura stacktraces, avisos PHP/SQL e páginas de erro indexadas que vazam versões.",
    },
    {
        "id": "reputacao_mencoes",
        "nome": "📰 Reputação, Menções & Alertas Externos",
        "descricao": "Busca menções externas ao domínio/link associadas a incidentes, CVEs ou phishing.",
    },
]


AUTOMACAO_DEFESA_TIPOS: dict[str, str] = {
    "auditoria_contas_2fa_senhas": "🔐 Caça-Falhas de Identidade (2FA Ausente & Senhas Provisórias)",
    "auditoria_iot_cftv_hardening": "📷 Busca de Falhas em Câmeras IP, DVRs, Alarmes & IoT",
    "conformidade_backup_cis": "🛡️ Verificação Automática de Backup 3-2-1-1-0 & CIS/LGPD",
    "monitor_ssl_headers": "🌐 Vigia de Certificado HTTPS & Headers OWASP de Domínio",
    "varredura_portas_criticas": "📡 Busca de Portas Críticas Expostas na Rede Interna (RFC1918)",
}

CYBER_DIDACTIC_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "ransomware_smb_rdp",
        "nome": "Ransomware & Movimentação Lateral (SMB / RDP)",
        "categoria": "Continuidade & Rede",
        "risco": "Crítica",
        "icone": "🦠",
        "anatomia_ataque": (
            "1. Entrada Inicial: O invasor obtém acesso via e-mail de phishing ou porta RDP (3389) exposta na internet.\n"
            "2. Movimentação Lateral: Usa protocolo SMB (porta 445) e credenciais administrativas repetidas para alcançar servidores e NAS.\n"
            "3. Impacto: Criptografa pastas compartilhadas e tenta apagar backups conectados na mesma rede."
        ),
        "como_buscar_falha": (
            "• Rode o Byte-Scanner na sub-rede local (ex.: 192.168.1.0/24) procurando portas 445 (SMB), 3389 (RDP) e 23 (Telnet).\n"
            "• Verifique se o servidor de backup está na mesma VLAN ou domínio Windows das estações comuns."
        ),
        "passo_a_passo_mitigacao": [
            "Jamais exponha RDP (3389) ou SMB (445) na internet; exija VPN WireGuard/IPsec + 2FA.",
            "Desative SMBv1 em todas as máquinas e separe senhas de administrador local (LAPS).",
            "Mantenha Backup 3-2-1-1-0 com pelo menos 1 cópia imutável (Object Lock) ou desconectada.",
        ],
        "comando_diagnostico": "Get-SmbServerConfiguration | Select EnableSMB1Protocol, EnableSMB2Protocol",
    },
    {
        "id": "bruteforce_credenciais",
        "nome": "Força Bruta, Credential Stuffing & Sequestro de Sessão",
        "categoria": "Identidade & Acesso (2FA)",
        "risco": "Alta",
        "icone": "🔑",
        "anatomia_ataque": (
            "1. Coleta: Vazamentos externos expõem combinações de e-mail e senha reutilizadas por colaboradores.\n"
            "2. Automação Ofensiva: Bots testam milhares de senhas por minuto (Credential Stuffing) em painéis sem rate-limit ou sem 2FA.\n"
            "3. Impacto: Acesso indevido a O.S., dados de clientes (LGPD) e configurações financeiras."
        ),
        "como_buscar_falha": (
            "• Execute a automação 'Caça-Falhas de Identidade' para listar contas sem 2FA TOTP ou com senha provisória.\n"
            "• Audite em 'Minha Segurança' os últimos IPs de acesso e sessões antigas abertas."
        ),
        "passo_a_passo_mitigacao": [
            "Habilite 2FA TOTP (Google/Microsoft Authenticator) para 100% dos usuários.",
            "Mantenha troca obrigatória de senha no 1º login ao cadastrar novos técnicos.",
            "Aplique princípio do menor privilégio nas permissões por setor.",
        ],
        "comando_diagnostico": "SysFix > Minha Segurança > Ativar 2FA TOTP + Revogar Sessões Antigas",
    },
    {
        "id": "owasp_web_headers",
        "nome": "Ataques Web: XSS, Clickjacking & Interceptação SSL/TLS",
        "categoria": "Segurança Web / OWASP",
        "risco": "Alta",
        "icone": "🌐",
        "anatomia_ataque": (
            "1. Downgrade/SSL Expirado: Sem HSTS ou com TLS vencido, conexões podem sofrer interceptação (Man-in-the-Middle) em redes Wi-Fi públicas.\n"
            "2. Clickjacking & XSS: Sem X-Frame-Options e Content-Security-Policy (CSP), páginas legítimas podem ser embutidas em iframes falsos ou executar scripts injetados."
        ),
        "como_buscar_falha": (
            "• No Byte-Scanner, selecione o modo 'Web / TLS / Certificados & Headers OWASP' e informe o domínio da empresa.\n"
            "• Confira se os 5 cabeçalhos (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy) retornam presentes."
        ),
        "passo_a_passo_mitigacao": [
            "Ative HTTPS obrigatório com TLS 1.2/1.3 e renovação automática Let's Encrypt / ACME.",
            "Adicione Strict-Transport-Security, Content-Security-Policy e X-Frame-Options: DENY no Nginx/Cloudflare.",
            "Crie uma automação 'Vigia de Certificado HTTPS' para alertar 15 dias antes do vencimento.",
        ],
        "comando_diagnostico": "curl -I https://seudominio.com.br",
    },
    {
        "id": "iot_cftv_botnet",
        "nome": "Invasão de Câmeras IP, DVRs, Alarmes & Botnets IoT",
        "categoria": "Automação, CFTV & IoT",
        "risco": "Crítica",
        "icone": "📷",
        "anatomia_ataque": (
            "1. Descoberta: Bots varrem a internet buscando portas 554 (RTSP), 8000/37777 (DVR) e 23 (Telnet) abertas automaticamente via UPnP.\n"
            "2. Exploração: Testam credenciais de fábrica (admin/admin, admin/12345) ou falhas de firmware antigo.\n"
            "3. Impacto: Vazamento de imagens internas e uso do DVR como pivô para invadir a rede da empresa."
        ),
        "como_buscar_falha": (
            "• Revise o setor Automação & IoT e rode a automação 'Busca de Falhas em Câmeras IP & IoT'.\n"
            "• Verifique no roteador de borda se o UPnP está ativo abrindo portas sem autorização."
        ),
        "passo_a_passo_mitigacao": [
            "Isole todas as câmeras, NVRs e sensores IoT em uma VLAN exclusiva sem acesso à VLAN do Financeiro/TI.",
            "Desative UPnP no roteador/firewall e substitua redirecionamento de portas por VPN.",
            "Troque 100% das senhas padrão e atualize o firmware dos gravadores.",
        ],
        "comando_diagnostico": "nmap -sT -p 23,80,554,1883,8000,37777 192.168.10.0/24",
    },
    {
        "id": "mitm_arp_vlan",
        "nome": "Interceptação Local (ARP Spoofing & Rede Plana sem VLAN)",
        "categoria": "Infraestrutura & Switches",
        "risco": "Média",
        "icone": "🔌",
        "anatomia_ataque": (
            "1. Rede Plana: Quando Wi-Fi de visitantes, bancada de testes de clientes e servidores usam a mesma faixa IP (ex.: tudo em 192.168.0.x).\n"
            "2. Envenenamento ARP / DHCP Rogue: Um notebook infectado na bancada anuncia-se como gateway e captura tráfego não criptografado."
        ),
        "como_buscar_falha": (
            "• Confirme se equipamentos de clientes em manutenção na Bancada TI estão em uma rede/VLAN separada dos computadores da loja/administração."
        ),
        "passo_a_passo_mitigacao": [
            "Crie uma VLAN exclusiva 'Bancada / Quarentena' com Client Isolation para testar PCs de clientes com vírus.",
            "Ative DHCP Snooping e Dynamic ARP Inspection (DAI) nos switches gerenciáveis.",
            "Separe Wi-Fi Visitantes do Wi-Fi Corporativo.",
        ],
        "comando_diagnostico": "arp -a  # Verifique se dois IPs diferentes compartilham o mesmo MAC do Gateway",
    },
    {
        "id": "dns_email_spoofing",
        "nome": "Falsificação de E-mail Corporativo (Phishing / BEC sem DMARC)",
        "categoria": "Domínio & E-mail",
        "risco": "Alta",
        "icone": "✉️",
        "anatomia_ataque": (
            "1. Spoofing: Criminosos enviam boletos ou ordens falsas fingindo ser `@suaempresa.com.br`.\n"
            "2. Falha: Se o DNS do domínio não possui registros SPF, DKIM e DMARC com política `p=quarantine` ou `p=reject`, provedores entregam o e-mail falso na caixa de entrada do cliente."
        ),
        "como_buscar_falha": (
            "• Consulte os registros TXT do seu domínio (`_dmarc.suaempresa.com.br` e registro `v=spf1`)."
        ),
        "passo_a_passo_mitigacao": [
            "Configure o registro TXT SPF listando apenas os servidores oficiais (Google Workspace / Microsoft 365).",
            "Ative assinatura criptográfica DKIM no painel do provedor de e-mail.",
            "Publique registro `_dmarc` iniciando em `p=quarantine` e evoluindo para `p=reject`.",
        ],
        "comando_diagnostico": "nslookup -type=TXT _dmarc.suaempresa.com.br",
    },
]


_NEWS_CACHE_LOCK = threading.Lock()
_NEWS_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}

_FALLBACK_CYBER_NEWS: list[dict[str, Any]] = [
    {
        "titulo": "CISA KEV: Alerta global para atualização imediata de VPNs, Firewalls de borda e hipervisores expostos",
        "fonte": "CISA KEV (Catálogo Oficial)",
        "categoria": "Vulnerabilidade Explorada",
        "data": "Recente",
        "resumo": "Agência de cibersegurança destaca exploração ativa de falhas de autenticação e injeção em appliances de borda sem patch. Recomendado desativar gerência WAN e aplicar correções.",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "destaque": "Crítica",
    },
    {
        "titulo": "CERT.br: Recomendações contra campanhas de phishing financeiro, QR Codes maliciosos e sequestro de contas sem MFA",
        "fonte": "CERT.br / NIC.br",
        "categoria": "Alerta Brasil",
        "data": "Recente",
        "resumo": "Crescimento de golpes direcionados a empresas brasileiras explorando engenharia social e boletos adulterados. Uso de 2FA baseado em aplicativo (TOTP) e validação DMARC bloqueiam a maioria dos vetores.",
        "url": "https://www.cert.br/",
        "destaque": "Alta",
    },
    {
        "titulo": "Botnets IoT miram DVRs, câmeras IP com RTSP exposto e roteadores com UPnP/Telnet habilitado",
        "fonte": "Threat Intel / BleepingComputer",
        "categoria": "IoT & CFTV",
        "data": "Recente",
        "resumo": "Variantes recentes de botnets automatizam varreduras em portas 23, 554, 8000 e 8291 para recrutar equipamentos não segmentados em ataques DDoS.",
        "url": "https://www.bleepingcomputer.com/",
        "destaque": "Alta",
    },
    {
        "titulo": "Ransomware moderno prioriza roubo de credenciais de backup e desativação de agentes EDR via RDP/SMB",
        "fonte": "The Hacker News",
        "categoria": "Ransomware & Defesa",
        "data": "Recente",
        "resumo": "Grupos de extorsão dupla focam em servidores de backup acessíveis pela mesma rede local. Isolamento de VLAN e imutabilidade (3-2-1-1-0) seguem como defesa essencial.",
        "url": "https://thehackernews.com/",
        "destaque": "Crítica",
    },
]


def _limpar_html_curto(texto: str, limite: int = 260) -> str:
    sem_tags = re.sub(r"<[^>]+>", " ", html.unescape(str(texto or "")))
    compacto = re.sub(r"\s+", " ", sem_tags).strip()
    if len(compacto) > limite:
        return compacto[: limite - 1].rstrip() + "…"
    return compacto


def _url_externa_segura(url: str) -> str:
    u = str(url or "").strip()
    if u.startswith(("https://", "http://")):
        return u[:400]
    return ""


class CyberNewsFeedService:
    """Coleta notícias reais de fontes públicas confiáveis de cibersegurança com cache e fallback offline."""

    CACHE_TTL_SECONDS = 900  # 15 minutos

    @classmethod
    def _fetch_cisa_kev(cls) -> list[dict[str, Any]]:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "SysFix-CyberRadar/2.9"},
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        vulns = list(raw.get("vulnerabilities") or [])
        vulns.sort(key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
        itens: list[dict[str, Any]] = []
        for v in vulns[:5]:
            cve = SecurityValidator.sanitizar_texto(v.get("cveID"))
            vendor = SecurityValidator.sanitizar_texto(v.get("vendorProject"))
            prod = SecurityValidator.sanitizar_texto(v.get("product"))
            nome = SecurityValidator.sanitizar_texto(v.get("vulnerabilityName"))
            itens.append({
                "titulo": f"{cve} — {vendor} {prod}: {nome}"[:180],
                "fonte": "CISA KEV (EUA)",
                "categoria": "CVE Explorada Ativamente",
                "data": str(v.get("dateAdded") or "")[:10],
                "resumo": _limpar_html_curto(v.get("shortDescription") or v.get("requiredAction") or ""),
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.startswith("CVE-") else "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "destaque": "Crítica",
            })
        return itens

    @classmethod
    def _fetch_rss(cls, url: str, fonte_nome: str, categoria: str, max_items: int = 5) -> list[dict[str, Any]]:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "SysFix-CyberRadar/2.9", "Accept": "application/rss+xml, application/xml, text/xml"},
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            xml_bytes = resp.read(350_000)
        root = ET.fromstring(xml_bytes)
        itens: list[dict[str, Any]] = []
        nodes = root.findall(".//item")
        if not nodes:
            nodes = root.findall(".//{http://www.w3.org/2005/Atom}entry")
        for node in nodes[:max_items]:
            titulo = (
                node.findtext("title")
                or node.findtext("{http://www.w3.org/2005/Atom}title")
                or ""
            )
            link = node.findtext("link") or ""
            if not link:
                atom_link = node.find("{http://www.w3.org/2005/Atom}link")
                if atom_link is not None:
                    link = atom_link.attrib.get("href", "")
            desc = (
                node.findtext("description")
                or node.findtext("{http://www.w3.org/2005/Atom}summary")
                or ""
            )
            pub = (
                node.findtext("pubDate")
                or node.findtext("{http://purl.org/dc/elements/1.1/}date")
                or node.findtext("{http://www.w3.org/2005/Atom}updated")
                or ""
            )
            titulo_limpo = _limpar_html_curto(titulo, 170)
            if not titulo_limpo:
                continue
            itens.append({
                "titulo": titulo_limpo,
                "fonte": fonte_nome,
                "categoria": categoria,
                "data": _limpar_html_curto(pub, 25),
                "resumo": _limpar_html_curto(desc, 250),
                "url": _url_externa_segura(link),
                "destaque": "Notícia Real",
            })
        return itens

    @classmethod
    def obter_noticias(cls, forcar: bool = False) -> dict[str, Any]:
        agora_ts = time.time()
        with _NEWS_CACHE_LOCK:
            if (
                not forcar
                and _NEWS_CACHE["data"] is not None
                and (agora_ts - _NEWS_CACHE["ts"]) < cls.CACHE_TTL_SECONDS
            ):
                return dict(_NEWS_CACHE["data"])

        coletadas: list[dict[str, Any]] = []
        fontes_ativas: list[str] = []
        tarefas = [
            ("CISA KEV", cls._fetch_cisa_kev),
            (
                "The Hacker News",
                lambda: cls._fetch_rss(
                    "https://feeds.feedburner.com/TheHackersNews",
                    "The Hacker News",
                    "Mundo Cyber",
                    5,
                ),
            ),
            (
                "BleepingComputer",
                lambda: cls._fetch_rss(
                    "https://www.bleepingcomputer.com/feed/",
                    "BleepingComputer",
                    "Ameaças & Zero-Day",
                    4,
                ),
            ),
            (
                "CERT.br",
                lambda: cls._fetch_rss(
                    "https://www.cert.br/rss/certbr-rss.xml",
                    "CERT.br",
                    "Avisos Brasil",
                    4,
                ),
            ),
        ]

        with ThreadPoolExecutor(max_workers=4) as pool:
            fut_map = {pool.submit(fn): nome for nome, fn in tarefas}
            for fut in as_completed(fut_map):
                nome_f = fut_map[fut]
                try:
                    parcial = fut.result()
                    if parcial:
                        coletadas.extend(parcial)
                        fontes_ativas.append(nome_f)
                except Exception:
                    continue

        ao_vivo = len(coletadas) > 0
        if not coletadas:
            coletadas = [dict(x) for x in _FALLBACK_CYBER_NEWS]
            fontes_ativas = ["Modo Contingência (Sem Internet no Servidor)"]

        resultado = {
            "ao_vivo": ao_vivo,
            "atualizado_em": _now_iso(),
            "fontes_ativas": sorted(fontes_ativas),
            "itens": coletadas[:18],
        }
        with _NEWS_CACHE_LOCK:
            _NEWS_CACHE["ts"] = agora_ts
            _NEWS_CACHE["data"] = resultado
        return dict(resultado)
