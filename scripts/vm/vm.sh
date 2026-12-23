# Manejar la maquina virtual de Windows 10 (D20) desde Git Bash. Receta en SKILLS.md, "Windows 10 en maquina
# virtual". Uso: source scripts/vm/vm.sh. La contrasena esta fuera del repositorio, junto a la maquina.
#
#   vmstart | vmstop                 arrancar sin ventana y esperar a la sesion | apagar
#   vmrun '<orden de cmd>'           como Administrador (sesion 0, sin escritorio)
#   vmjob admin|user x.ps1 [seg]     en la sesion de "tester", elevado o no; devuelve su salida
#   vmput <origen> <destino> | vmget <origen> <destino> | vmshot <archivo.png>
export MSYS_NO_PATHCONV=1
VM=ReWALL-Win10
VBOX="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
vmpw() { cat "/c/VMs/$VM/password.txt"; }
vmguest() { "$VBOX" guestcontrol $VM "$1" --username Administrator --password "$(vmpw)" "${@:2}"; }
vmrun() { vmguest run --exe 'C:\Windows\System32\cmd.exe' --wait-stdout --timeout 600000 -- /c "$1" 2>&1; }
vmput() { vmguest copyto "$(cygpath -w "$1")" "$2"; }
vmget() { rm -f "$2"; vmguest copyfrom "$1" "$(cygpath -w "$2")"; }
vmshot() { "$VBOX" controlvm $VM screenshotpng "$(cygpath -w "$1")"; }
vmstart() {
    "$VBOX" startvm $VM --type headless || return 1
    for _ in $(seq 1 60); do
        sleep 10
        vmrun 'query session' | grep -q 'tester.*Active' && return 0
    done
    return 1
}
vmstop() { vmrun 'shutdown /s /t 5' >/dev/null; }
vmjob() {
    local kind="$1" script="$2" limit="${3:-600}" log
    log=$(mktemp)
    vmrun 'del /q C:\jobs\'"$kind"'.done C:\jobs\'"$kind"'.log 2>nul' >/dev/null
    vmput "$script" 'C:\jobs\current-'"$kind"'.ps1' >/dev/null || return 1
    vmrun "schtasks /run /tn job-$kind" >/dev/null || return 1
    for _ in $(seq 1 $((limit / 5))); do
        vmrun 'if exist C:\jobs\'"$kind"'.done echo DONE' | grep -q DONE && break
        sleep 5
    done
    vmget 'C:\jobs\'"$kind"'.log' "$log" >/dev/null 2>&1
    iconv -f UTF-16 -t UTF-8 "$log" 2>/dev/null | tr -d '\r'
    rm -f "$log"
    echo "<- codigo $(vmrun 'type C:\jobs\'"$kind"'.done' | tr -d '\r\n')"
}
