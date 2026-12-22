//! La ayuda y los mensajes fijos de la CLI, en español y juntos, para separarlos y traducirlos
//! con el resto de textos (R42, decisión D9).

/// `rewall --help`.
pub(crate) const HELP: &str = "\
rewall: explica por qué un programa no tiene internet (Windows Filtering Platform).

Uso:
  rewall why <programa> [--to ip[:puerto]] [--tcp|--udp] [--details] [--json] [--state <state.xml>]
  rewall why --last [<programa>] [--details] [--json]
  rewall why --watch [<programa>] [--details] [--json]
  rewall status [--json] [--state <state.xml>]

Órdenes:
  why <programa>        Deduce de las reglas de WFP si el programa tiene internet y, si no,
                        qué filtro lo bloquea, de quién es, si su dueño sigue instalado y
                        qué se puede hacer. <programa> es una ruta (C:\\...\\java.exe o
                        \\device\\harddiskvolume2\\...), un ejecutable (java.exe) o un nombre
                        (java): se busca en el PATH, en App Paths, en las reglas de WFP y en
                        los descartes recientes. Si hay varios, pide elegir con la ruta.
  why --last            Explica los descartes del registro de WFP (los últimos 100-150; se
                        vacía al reiniciar), sin el ruido: escaneos de puertos, descubrimiento
                        de la red local y descartes sin programa.
  why --watch           Explica cada descarte en el momento en que ocurre. Ctrl+C sale y
                        cancela la suscripción.
  status                Proveedores y subcapas de WFP por peso, con sus filtros, su dueño y si
                        sigue instalado; avisa de los huérfanos (reglas de programas ya
                        desinstalados), de los empates de peso y de si WFP registra los
                        descartes.

Opciones:
  --to ip[:puerto]      Destino de la conexión: 192.0.2.1, 192.0.2.1:443 o [2001:db8::1]:443.
                        Sin --to, cualquier destino de internet.
  --tcp, --udp          Protocolo (por defecto, TCP).
  --details             Añade claves, identificadores, pesos, las pruebas del dueño y lo que
                        decide cada subcapa. Con --last y --watch, enseña también el ruido,
                        agrupado y aparte.
  --json                Salida en JSON (con --watch, un objeto por línea).
  --state <state.xml>   Analiza una copia de netsh wfp show state en vez de este PC, sin
                        administrador. Solo con why <programa> y status. El dueño de cada
                        filtro se comprueba en este PC. La copia tiene que estar en una
                        unidad de este PC, sin enlaces en su ruta.
  -h, --help            Esta ayuda.
  -V, --version         La versión.

Sin --state, rewall lee WFP de este PC y necesita una consola de administrador. Para guardar
una copia (en una consola de administrador, fuera de la carpeta del proyecto):
  netsh wfp show state file=C:\\ruta\\state.xml

En una consola, el texto se escribe en UTF-16 y los acentos se ven bien. Si se redirige a un
archivo o a otro programa, va en UTF-8: en PowerShell 5.1, antes de redirigirlo o guardarlo en
una variable, [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 (si no, los acentos
salen mal).

Códigos de salida:
  0  Hecho (también si el programa está bloqueado: lo dice el texto).
  1  No se pudo leer WFP, la copia o el registro de eventos.
  2  Uso incorrecto: orden u opciones que no valen.
  3  Hace falta una consola de administrador (o --state).
  4  No se encontró el programa.
  5  Hay varios programas con ese nombre: repite la orden con la ruta.
";

/// Sin administrador y sin `--state`.
pub(crate) const NEEDS_ADMIN: &str = "\
rewall necesita una consola de administrador para leer WFP de este PC.

  - Abre PowerShell o Windows Terminal como administrador (clic derecho, \"Ejecutar como
    administrador\") y repite la orden.
  - O analiza una copia sin administrador: guárdala en una consola de administrador con
      netsh wfp show state file=C:\\ruta\\state.xml
    y después: rewall why <programa> --state C:\\ruta\\state.xml
    (o rewall status --state C:\\ruta\\state.xml).
";

/// La recogida de eventos está apagada (`why --last`).
pub(crate) const EVENTS_DISABLED: &str = "\
WFP no está registrando los descartes (la recogida de eventos está apagada), así que no hay
nada que explicar con --last.

  - rewall why <programa> lo deduce de las reglas de WFP, sin eventos.
  - Para activarla, en una consola de administrador: netsh wfp set options netevents=on
";
