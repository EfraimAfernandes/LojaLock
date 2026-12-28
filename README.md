<div align="center">
  <img src="assets/lojalock.png" alt="LojaLock" width="96" />
  <h1>LojaLock</h1>
  <p><strong>Controle de acesso simples e local para Windows</strong> — bloqueie aplicativos (e todos os seus subprocessos) e pastas inteiras com uma Senha Mestra.</p>
  <p>
    <a href="https://github.com/EfraimAfernandes/LojaLock/releases/latest">
      <img src="https://img.shields.io/badge/Download-LojaLock__Setup.exe-F97316?style=for-the-badge&logo=windows" alt="Download LojaLock" />
    </a>
  </p>
</div>

---

O **LojaLock** foi criado para donos de lojas, pequenos negócios e qualquer pessoa que compartilha o computador no Windows e precisa impedir o acesso a **programas específicos** ou **pastas importantes** sem configurações complicadas.

Basta instalar com dois cliques, criar uma **Senha Mestra**, clicar no ícone da Área de Trabalho que deseja bloquear — e pronto.

## Principais Recursos

- **Bloqueio por ícone da Área de Trabalho (`+ Bloquear Ícone / App`)**
  - Lista automaticamente os ícones da **Área de Trabalho** (inclusive OneDrive e Pública), **Menu Iniciar** e **Abertos Agora**.
  - Resolve o atalho (`.lnk`) e descobre com segurança a pasta raiz do programa (`app_root`), bloqueando **o executável principal e todos os subprocessos `.exe` em qualquer subpasta** automaticamente.
  - Se o atalho apontar para uma pasta, já encaminha para o bloqueio de pastas.
  - Possui proteção integrada contra bloqueio acidental de diretórios críticos do Windows (`System32`, `Program Files`, `WindowsApps`, `Desktop`, `Downloads`, etc.).
- **Bloqueio de pastas (NTFS ACLs via `icacls`)**
  - Aplica negação de acesso usando o SID do usuário atual (compatível com contas Microsoft e OneDrive).
  - Rebloqueia pastas liberadas automaticamente ao esconder o painel (configurável).
  - Gera **Script de Emergência (`.bat`)** para restauração manual caso o programa seja removido incorretamente.
- **Desbloqueio temporário inteligente**
  - **Liberar por 15 minutos** ou **Liberar até fechar** (libera a pasta inteira do app para que subprocessos/helpers funcionem sem abrir múltiplos avisos).
- **Rápido e leve**
  - Regras cacheadas em memória (zero leitura SQLite no loop de monitoramento) e cache de processos `PID → (create_time, exe)` (~3 ms por ciclo).
  - Todas as operações pesadas (`bcrypt`, `icacls`, `schtasks`, varredura de atalhos) rodam fora da thread da interface com polling thread-safe (`queue.Queue`).
  - Empacotado em `--onedir` para abertura instantânea.
- **Fácil de reencontrar**
  - Clicar novamente no atalho **LojaLock** na Área de Trabalho traz a janela aberta direto para frente (IPC via Named Event Win32).
  - Inicialização automática com privilégios elevados via **Agendador de Tarefas do Windows (`schtasks`)**.
- **Segurança local**
  - 100% offline — nenhum dado sai do computador.
  - Senha Mestra, resposta de segurança e código de recuperação (`LL-XXXX-XXXX-XXXX`) protegidos com `bcrypt` (custo 12 + salt).
  - Dados armazenados localmente em `%APPDATA%\LojaLock\lojalock.db`.

## Instalação (Usuários)

1. Baixe **`LojaLock_Setup.exe`** na página de [**Releases**](https://github.com/EfraimAfernandes/LojaLock/releases/latest).
2. Dê dois cliques no instalador e aceite a permissão de Administrador.
3. A opção **Criar atalho na Área de Trabalho** já vem marcada — conclua a instalação.
4. Na primeira abertura, crie sua **Senha Mestra**, escolha uma **Pergunta de Segurança** e anote o **Código de Recuperação**.

> **Aviso sobre Windows SmartScreen:** por ser um projeto open-source sem certificado digital comercial de assinatura de código, o Windows pode exibir *"O Windows protegeu o computador"* na primeira execução. Clique em **Mais informações → Executar assim mesmo**.

> **Dica de segurança:** após cadastrar suas pastas protegidas, abra **Configurações → Exportar Script de Emergência (.bat)** e guarde o arquivo em um pen drive ou local seguro.

## Estrutura do Projeto

| Arquivo | Função |
|---|---|
| `main.py` | Ponto de entrada, elevação UAC, trava de instância única, IPC e bootstrap dos serviços. |
| `ui.py` | Interface Cleanroom Dark Mode em `CustomTkinter` (`SetupDialog`, `PasswordPromptDialog`, `RecoveryDialog`, `BlockedAppPopup`, `IconPickerDialog` e painel principal). |
| `shortcut_resolver.py` | Parser binário rápido de arquivos `.lnk` (MS-SHLLINK), fallback em lote `WScript.Shell` e inferência segura de `app_root`. |
| `locker_apps.py` | Monitor leve em background (`psutil` com cache PID e regras em memória) com bloqueio recursivo por prefixo de `app_root`. |
| `locker_folders.py` | Bloqueio/desbloqueio fail-safe via `icacls` (SID do usuário) e gerador de script `.bat` de emergência. |
| `security.py` | Hashing `bcrypt`, código de recuperação, UAC, Mutex `Local\` e evento IPC `Local\LojaLock_ShowWindow_Event_v2`. |
| `database.py` | Persistência SQLite thread-safe com migração automática de esquema. |
| `startup.py` | Inicialização automática elevada via Agendador de Tarefas (`schtasks`). |
| `tray.py` | Ícone dinâmico na Bandeja do Sistema (`pystray` + `Pillow`). |
| `LojaLock_Installer.iss` | Script do Inno Setup para gerar `LojaLock_Setup.exe`. |
| `compilar_lojalock.bat` | Script auxiliar para compilar o app localmente no Windows. |

## Executar a partir do Código-Fonte

Requer **Windows 10/11** e **Python 3.11+**:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Para iniciar minimizado na bandeja do sistema:

```powershell
python main.py --minimized
```

## Compilar o Executável e o Instalador

1. Gere a pasta compilada (`--onedir`) com PyInstaller:

```powershell
pyinstaller --noconfirm --clean --onedir --noconsole --uac-admin --name LojaLock --icon=assets\lojalock.ico --add-data "assets\lojalock.ico;assets" --collect-all customtkinter main.py
```

2. Com o [Inno Setup 6](https://jrsoftware.org/isinfo.php) instalado, compile o instalador:

```powershell
ISCC.exe LojaLock_Installer.iss
```

O instalador final será gerado em `installer_output\LojaLock_Setup.exe`.

## Limitações Conhecidas

O LojaLock é um controle de acesso **local e prático** para computadores de loja/uso diário. Usuários com privilégios de Administrador no Windows que conheçam ferramentas avançadas do sistema (como Gerenciador de Tarefas em modo elevado, Prompt de Comando ou `icacls`) podem contornar o bloqueio.

## Créditos e Agradecimentos

Agradecimento especial à **[Hemely Menetrier](https://github.com/HemelyMenetrier)** — este projeto só existe por causa dela e foi refinado com base nos testes reais e no feedback de debug que ela enviou.

## Contribuições

Sugestões, correções e melhorias são bem-vindas! Abra uma *issue* ou envie um *pull request*.

## Licença

Distribuído sob a licença [MIT](LICENSE).
