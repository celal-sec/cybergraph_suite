#!/usr/bin/env bash
set -e

cat << 'ASCII'
                                      __,
                                  ,'`  `',
                                 .' ,@@, ',
                                  , `##` ,`                            _
                               ,~'`\,__,/`'~,                       ,'```\
                           _,'`   ,'  : ',   `':_                   |    :`
                __      ,~'`     ,`   :  `\      '~,      __      ,~`':.~`
             ,'`  `',,'`        ,`    :   `\        `':_~`  `',,'`
            .' ,@@, ',         /`     :     \          | .@@, `,
            ', '##` ,`        /       :      ),        \ `##' .'
             '~____:`'~,    .(        :       ',    _:'`~,_._:'
                '`      `~,_'      _,:\,_      ',,~'      `|
                .`        ,''~_ .:`      `~, _:'`,         :
                .`       ,`    |'  ,/@@\,  '|    `\        :
                .`      /`     |  |@@@@@@|  )      \       :
                .`     /       |  |@@@@@@|  :       ).     :
                .`   .(        |,  )|@@|(` .|        ),    :
                .`  .'      ,~'``~_      _:` '~,      ',   :
                .` ,'   _,'`       ''~/''`      `':_   ',  :
             .~'``'(,,~'`             :             '~,_/'``'~,
            .' .@@, '.                :                | .@@, ',
            ', '##' .'````````````````|````````````````, '##( .'
           ,~',,  .,'~,,              :             .,~':_   ,'
  .:~~:_,'`    ````    `'~,           :          _:'`    ````
  |    |                   `~,,       :       ,~'
  )_  ,'                      `'~_.:'``'~,_:'`
    ``                            ( .,\, ',
                                 ', '#@( .'
                                  ',    ,'
                                    `''`
                       [ C Y B E R G R A P H ]
ASCII
echo ""

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_BIN="/usr/local/bin/cybergraph"
LOCAL_BIN="$HOME/.local/bin/cybergraph"

echo "[*] CYBERGRAPH kuruluyor ($APP_DIR)..."

if ! python3 -c "import PyQt6" 2>/dev/null && ! python3 -c "import PySide6" 2>/dev/null; then
    echo "[*] PyQt6 bulunamadı, pip ile kuruluyor..."
    pip3 install --user -r "$APP_DIR/requirements.txt" || pip3 install --break-system-packages -r "$APP_DIR/requirements.txt"
fi

chmod +x "$APP_DIR/main.py"

LAUNCHER_CONTENT="#!/usr/bin/env bash
exec python3 \"$APP_DIR/main.py\" \"\$@\"
"

if [ -w "/usr/local/bin" ] || sudo -n true 2>/dev/null; then
    echo "$LAUNCHER_CONTENT" | sudo tee "$TARGET_BIN" >/dev/null
    sudo chmod +x "$TARGET_BIN"
    echo "[+] Komut kuruldu: $TARGET_BIN"
else
    mkdir -p "$HOME/.local/bin"
    printf "%s" "$LAUNCHER_CONTENT" > "$LOCAL_BIN"
    chmod +x "$LOCAL_BIN"
    echo "[+] Komut kuruldu: $LOCAL_BIN"
    if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
        echo "[!] Not: PATH içine ~/.local/bin eklemeniz gerekebilir:"
        echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
fi

# Linux uygulama menüsü kısayolu (.desktop)
DESKTOP_DIR="$HOME/.local/share/applications"
mkdir -p "$DESKTOP_DIR"
cat > "$DESKTOP_DIR/cybergraph.desktop" <<EOF
[Desktop Entry]
Name=CYBERGRAPH
Comment=eDEX-UI & Maltego-inspired Linux Network Recon & Topology Suite
Exec=python3 $APP_DIR/main.py
Icon=$APP_DIR/assets/cybergraph_logo.jpg
Terminal=false
Type=Application
Categories=Network;Security;System;
EOF

echo "[✓] Kurulum tamamlandı! Artık terminalden doğrudan 'cybergraph' yazarak başlatabilirsin."
