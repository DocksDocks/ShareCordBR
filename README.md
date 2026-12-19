# ShareCordBR

Aplicativo nativo para Windows feito em **Rust + Rune** para liberar compartilhamento de tela (**Go Live**), câmera e chamadas no **Discord Normal** e no **Discord Phoenix** no Brasil — passando **somente o Discord** pela VPN WireGuard (`sing-box` + Wintun), sem mexer no ping de jogos, navegador ou outros programas.

---

## Passo a passo fácil

### 1. Baixe e abra o ShareCordBR

1. Vá em **Releases** aqui no GitHub e baixe **`ShareCordBR.exe`** (executável único portátil — não precisa instalar nem extrair nada).
2. Abra **`ShareCordBR.exe`**.

<p align="center">
  <img src="docs/screenshots/tela-inicial.png" alt="Tela inicial do ShareCordBR" width="380">
</p>

---

### 2. Conecte uma VPN grátis (só na primeira vez)

Você **não precisa** baixar um arquivo `.conf` na mão se não quiser:

1. Clique em **Entrar com Proton VPN (grátis)**.
2. Se ainda não tiver conta, clique em **Criar conta grátis** para abrir o site oficial do Proton no navegador.
3. Digite seu e-mail/usuário e senha do Proton, deixe **Manter sessão salva (criptografada)** ativado (padrão) e clique em **Conectar conta**.
   - Sua **senha nunca é salva**: apenas o token OAuth da sessão é protegido com a criptografia nativa do Windows (**DPAPI**). Nas próximas vezes, basta clicar em **Atualizar servidor mais rápido** para renovar o servidor mais próximo do Brasil em 1 clique — sem precisar logar de novo.
   - Se o Proton pedir verificação humana (**CAPTCHA**), uma janela escura abre automaticamente — assim que concluir, ela fecha sozinha e o ShareCordBR escolhe o servidor gratuito **mais próximo do Brasil** (por distância e latência TCP).
   - Se preferir usar outro provedor (**Cloudflare WARP / wgcf**, **Mullvad**, **Windscribe**, **Hide.me** ou **VPS própria fora do Brasil**), clique em **Usar arquivo `.conf`** ou apenas **arraste qualquer arquivo `.conf` WireGuard** para dentro da janela.

<p align="center">
  <img src="docs/screenshots/login-proton.png" alt="Login integrado Proton VPN Free" width="380">
</p>

---

### 3. Escolha o Discord e clique em Conectar

1. Em **Discord**, escolha **`Normal`**, **`Phoenix`** ou **`Ambos`** (o ponto verde indica quais estão instalados no seu PC).
2. Em **Voz e câmera**, escolha:
   - **`Na VPN`** *(recomendado para câmera)*: passa Go Live, **câmera** e voz do Discord pela VPN (jogos, navegador e todo o restante do PC continuam fora dela).
   - **`Direta BR`**: mantém suas chamadas de voz diretas no Brasil com ping baixo enquanto o Go Live vai pela VPN. **Ao ligar ou assistir uma câmera**, o ShareCordBR move a chamada automaticamente para a VPN (pode haver uma reconexão breve do áudio) e volta para o Brasil 15s depois que as câmeras desligarem. Se quiser usar câmera sem nenhuma reconexão de áudio, use **`Na VPN`**.
3. Clique em **Conectar** e aprove o aviso de administrador do Windows (UAC), necessário apenas para subir o adaptador virtual **`ShareCordBR`**. Quando conectado, o app mostra a localização do servidor e o ping ao vivo logo abaixo do status.

<p align="center">
  <img src="docs/screenshots/conectado.png" alt="ShareCordBR conectado com Discord Normal e Phoenix e voz Direta BR" width="380">
</p>

---

### 4. Configurações extras (ícone de engrenagem)

Clique no ícone de engrenagem (**⚙**) no canto superior direito para abrir as **Configurações**:

- **Reiniciar Discord ao conectar:** fecha conexões antigas para o Discord já entrar direto pelo túnel.
- **Manter na bandeja ao fechar:** deixa o app funcionando ao lado do relógio quando você fecha a janela.
- **Iniciar com o Windows:** registra o app nos *Aplicativos de inicialização* do Gerenciador de Tarefas e inicia discretamente na bandeja (sem precisar de instalador).
- **Discord Phoenix portátil:** permite apontar manualmente um executável personalizado (`.exe`).
- **Atualizar:** atualiza a lista de instalações detectadas do Discord.
- **Validar / Testar conexão:** checa o perfil WireGuard e mede `RX / TX` reais do adaptador `ShareCordBR`.
- **Licença MIT:** exibe a licença do projeto e os avisos do `sing-box`.

<p align="center">
  <img src="docs/screenshots/configuracoes.png" alt="Modal de Configurações do ShareCordBR" width="380">
</p>

---

## Dúvidas comuns

- **Preciso pagar VPN ou ter conta no Proton?** Não. O plano gratuito do Proton VPN não tem limite mensal de dados, e o ShareCordBR também aceita qualquer arquivo `.conf` WireGuard fora do Brasil.
- **A câmera não liga ou o áudio reconecta ao ligar câmera:** o Discord usa a mesma conexão UDP da chamada de voz para transmitir a câmera. Em **`Direta BR`**, o ShareCordBR move automaticamente a chamada para a VPN quando uma câmera é ligada (podendo causar uma reconexão rápida do áudio) e retorna ao Brasil 15s depois que as câmeras desligarem. Para usar câmera sem reconectar o áudio, escolha **`Na VPN`** (seus jogos continuam fora da VPN).
- **Afeta o ping dos meus jogos?** Não. Apenas os processos selecionados do Discord usam o túnel; jogos, navegador e outros apps continuam saindo direto pela sua internet no Brasil.
- **Altera arquivos do Discord?** Não. Nenhum executável ou arquivo (`app.asar`) do Discord é modificado.
- **Como fico sabendo de atualizações?** Quando houver uma nova release estável no GitHub, um ícone verde discreto de download aparece ao lado de `ShareCordBR` no topo da janela. Ao clicar, o app baixa o novo `ShareCordBR.exe`, valida o hash SHA-256 oficial e reinicia sozinho — sem instalador (com botão **Abrir no GitHub** como alternativa se a pasta não permitir escrita).

---

## Segurança e privacidade

- Sua senha do Proton VPN nunca é gravada em disco (usada apenas em memória durante a autenticação SRP-6a e limpa logo em seguida).
- Se você mantiver **Manter sessão salva (criptografada)** ativado, apenas os tokens OAuth são gravados em `proton-session.dpapi` usando **Windows DPAPI** (vinculado à sua conta do Windows), e você pode encerrar e apagar a sessão quando quiser em **Sair da conta**.
- As configurações do túnel são enviadas ao `sing-box.exe` via `stdin` sem deixar chaves privadas salvas em `runtime/`.
- Quando o perfil `.conf` tem apenas IPv4, o `sing-box` bloqueia saídas IPv6 dos processos do Discord para evitar vazamento pela operadora local.
- O binário `sing-box.exe` é extraído em `%LOCALAPPDATA%\ShareCordBR\bin\` e tem tamanho e SHA-256 conferidos contra [`vendor/singbox-manifest.json`](vendor/singbox-manifest.json) antes de conectar.
- Arquivos `*.conf`, `*.dpapi`, chaves e dados locais são ignorados pelo `.gitignore`.

---

## Para desenvolvedores

```text
.
├── Cargo.toml                        # Workspace Rust (golive-core e sharecord-br)
├── rust-toolchain.toml               # Toolchain Rust + clippy + rustfmt
├── .cargo/config.toml                # Linker rust-lld para builds MSVC
├── docs/screenshots/                 # Prints usados neste README
├── crates/
│   ├── golive-core/src/              # Núcleo: WireGuard, descoberta Discord Normal/Phoenix,
│   │   ├── discord.rs                # rotas sing-box, rota dinâmica /32, tailer de logs,
│   │   ├── log_watcher.rs            # cliente Proton SRP-6a + seleção por proximidade/RTT,
│   │   ├── proton.rs                 # Win32 IpHelper e verificador silencioso de updates
│   │   ├── route_table.rs
│   │   ├── routes.rs
│   │   ├── settings.rs
│   │   ├── singbox.rs
│   │   ├── tunnel.rs
│   │   ├── update.rs
│   │   └── wireguard.rs
│   └── golive-app/
│       ├── assets/                   # Ícone oficial do ShareCordBR (PNG/ICO)
│       ├── build.rs                  # Embedding do ícone no executável Windows (PE)
│       └── src/
│           ├── captcha_webview.rs    # Janela nativa escura WebView2 para CAPTCHA do Proton
│           ├── embedded_runtime.rs   # Extração e validação SHA-256 do sing-box embutido
│           ├── main.rs               # Inicialização Rune, barra customizada, bandeja e updater
│           └── ui.rs                 # Interface completa, modais e testes headless
├── scripts/
│   ├── prepare-singbox.ps1           # Baixa e valida sing-box v1.14.10
│   ├── generate-icon.ps1             # Gera ícone PNG/ICO multirresolução
│   └── build-release.ps1             # Gera o executável único ShareCordBR.exe em release/
└── vendor/
    └── singbox-manifest.json         # Manifesto SHA-256 do sing-box.exe
```

### Compilar no Windows

```powershell
# 1. Baixar e validar o runtime sing-box v1.14.10
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/prepare-singbox.ps1

# 2. Lint, testes e build de release (executável único)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
cargo build --release -p sharecord-br --features embed-runtime

# 3. Gerar e validar release/ShareCordBR.exe
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1
```

Subcomandos CLI úteis (sem abrir janela gráfica):
- `ShareCordBR.exe --check-runtime` — extrai e valida o SHA-256 do `sing-box` embutido.
- `ShareCordBR.exe --check-discovery` — mostra instalações detectadas do Discord Normal e Phoenix.
- `ShareCordBR.exe --check-config <arquivo.conf>` — valida um `.conf` diretamente no `sing-box check -c stdin`.

---

## Licença

O **ShareCordBR** (código Rust, interface, scripts, screenshots e assets deste repositório) é licenciado sob a **[Licença MIT](LICENSE)**.

O binário externo **`sing-box.exe`** (com driver Wintun embutido) é executado como processo separado e distribuído sob sua própria licença upstream (**`GPL-3.0-or-later`**), sendo extraído em `%LOCALAPPDATA%\ShareCordBR\bin\` junto com `SINGBOX_LICENSE`. Veja [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) para todos os créditos de terceiros (incluindo o ícone `settings` do **Lucide Icons** sob licença ISC).
