//! La ayuda y los mensajes de varias líneas, tal como salen en la consola.

use rewall_model::Lang;

/// `rewall --help`. Las dos dicen lo mismo, en el mismo orden.
#[rustfmt::skip]
pub(crate) fn help(lang: Lang) -> &'static str {
    lang.pick(
"\
rewall: explica por qué un programa no tiene internet (Windows Filtering Platform).

Uso:
  rewall why <programa> [--to ip[:puerto]] [--tcp|--udp] [--details] [--json] [--state <state.xml>]
  rewall why --last [<programa>] [--details] [--json]
  rewall why --watch [<programa>] [--details] [--json]
  rewall status [--json] [--state <state.xml>]
  rewall log [<programa>] [--json]
  rewall service install | uninstall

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
  log [<programa>]      El historial de bloqueos del servicio, del más reciente al más antiguo,
                        con las veces y lo que bloquea cada uno. Necesita el servicio en marcha.
  service install       Para el desarrollo: copia ReWALL a Archivos de programa, crea su
                        servicio y lo arranca. Si algo falla, lo deshace.
  service uninstall     Para el servicio y lo borra, con su carpeta.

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

Con el servicio de ReWALL en marcha, why <programa>, why --last (que usa su historial), status
y log se lo preguntan a él y no necesitan administrador; lo dice la salida. Sin administrador no
se enseñan las rutas de los programas de otros usuarios. Sin el servicio, y para why --watch y
service, sin --state hace falta una consola de administrador.
Para guardar una copia (en una consola de administrador, fuera de la carpeta del proyecto):
  netsh wfp show state file=C:\\ruta\\state.xml

En una consola, el texto se escribe en UTF-16 y los acentos se ven bien. Si se redirige a un
archivo o a otro programa, va en UTF-8: en PowerShell 5.1, antes de redirigirlo o guardarlo en
una variable, [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 (si no, los acentos
salen mal).

Códigos de salida:
  0  Hecho (también si el programa está bloqueado: lo dice el texto).
  1  No se pudo leer WFP, la copia, el registro de eventos o el historial, o instalar o quitar
     el servicio.
  2  Uso incorrecto: orden u opciones que no valen.
  3  Hace falta una consola de administrador (o --state).
  4  No se encontró el programa.
  5  Hay varios programas con ese nombre: repite la orden con la ruta.
",
"\
rewall: explains why a program has no internet access (Windows Filtering Platform).

Usage:
  rewall why <program> [--to ip[:port]] [--tcp|--udp] [--details] [--json] [--state <state.xml>]
  rewall why --last [<program>] [--details] [--json]
  rewall why --watch [<program>] [--details] [--json]
  rewall status [--json] [--state <state.xml>]
  rewall log [<program>] [--json]
  rewall service install | uninstall

Commands:
  why <program>         Works out from the WFP rules whether the program has internet access
                        and, if not, which filter blocks it, who owns it, whether its owner is
                        still installed and what you can do. <program> is a path
                        (C:\\...\\java.exe or \\device\\harddiskvolume2\\...), an executable
                        (java.exe) or a name (java): it is looked up in the PATH, in App Paths,
                        in the WFP rules and in the recent drops. If there are several, it asks
                        you to choose one by its path.
  why --last            Explains the drops in the WFP log (the last 100-150; it is emptied on
                        restart), leaving out the noise: port scans, local network discovery
                        and drops without a program.
  why --watch           Explains each drop as it happens. Ctrl+C exits and cancels the
                        subscription.
  status                WFP providers and sublayers by weight, with their filters, their owner
                        and whether it is still installed; warns about orphans (rules from
                        programs that are no longer installed), weight ties and whether WFP
                        records drops.
  log [<program>]       The history of blocks of the service, newest first, with how many times
                        and what blocks each one. It needs the service to be running.
  service install       For development: copies ReWALL to Program Files, creates its service
                        and starts it. If anything fails, it is undone.
  service uninstall     Stops the service and deletes it, along with its folder.

Options:
  --to ip[:port]        Destination of the connection: 192.0.2.1, 192.0.2.1:443 or
                        [2001:db8::1]:443. Without --to, any internet destination.
  --tcp, --udp          Protocol (TCP by default).
  --details             Adds keys, identifiers, weights, the evidence about the owner and what
                        each sublayer decides. With --last and --watch, it also shows the
                        noise, grouped and kept apart.
  --json                JSON output (with --watch, one object per line).
  --state <state.xml>   Analyzes a copy from netsh wfp show state instead of this PC, without
                        administrator rights. Only with why <program> and status. The owner of
                        each filter is checked on this PC. The copy has to be on a drive of
                        this PC, with no links in its path.
  -h, --help            This help.
  -V, --version         The version.

With the ReWALL service running, why <program>, why --last (which uses its history), status and
log ask the service and do not need administrator rights; the output says so. Without them, the
paths of other users' programs are not shown. Without the service, and for why --watch and
service, without --state an administrator console is needed.
To save a copy (in an administrator console, outside the project folder):
  netsh wfp show state file=C:\\path\\state.xml

In a console, the text is written in UTF-16 and accented letters look right. If it is redirected
to a file or to another program, it is written in UTF-8: in PowerShell 5.1, before redirecting it
or saving it in a variable, run
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8 (otherwise, accented letters and quotes
come out wrong).

Exit codes:
  0  Done (also if the program is blocked: the text says so).
  1  WFP, the copy, the event log or the history could not be read, or the service could not be
     installed or removed.
  2  Incorrect usage: a command or options that are not valid.
  3  An administrator console is needed (or --state).
  4  The program was not found.
  5  There are several programs with that name: repeat the command with the path.
",
    )
}

/// Sin administrador y sin `--state`.
#[rustfmt::skip]
pub(crate) fn needs_admin(lang: Lang) -> &'static str {
    lang.pick(
"\
rewall necesita una consola de administrador para leer WFP de este PC.

  - Abre PowerShell o Windows Terminal como administrador (clic derecho, \"Ejecutar como
    administrador\") y repite la orden.
  - O analiza una copia sin administrador: guárdala en una consola de administrador con
      netsh wfp show state file=C:\\ruta\\state.xml
    y después: rewall why <programa> --state C:\\ruta\\state.xml
    (o rewall status --state C:\\ruta\\state.xml).
  - Con el servicio de ReWALL en marcha, why y status no necesitan administrador
    (se instala con rewall service install, como administrador).
",
"\
rewall needs an administrator console to read WFP on this PC.

  - Open PowerShell or Windows Terminal as administrator (right-click, \"Run as
    administrator\") and repeat the command.
  - Or analyze a copy without administrator rights: save it in an administrator console with
      netsh wfp show state file=C:\\path\\state.xml
    and then: rewall why <program> --state C:\\path\\state.xml
    (or rewall status --state C:\\path\\state.xml).
  - With the ReWALL service running, why and status do not need administrator
    rights (it is installed with rewall service install, as administrator).
",
    )
}

/// La recogida de eventos está apagada (`why --last`).
#[rustfmt::skip]
pub(crate) fn events_disabled(lang: Lang) -> &'static str {
    lang.pick(
"\
WFP no está registrando los descartes (la recogida de eventos está apagada), así que no hay
nada que explicar con --last.

  - rewall why <programa> lo deduce de las reglas de WFP, sin eventos.
  - Para activarla, en una consola de administrador: netsh wfp set options netevents=on
",
"\
WFP is not recording drops (event collection is off), so there is nothing to explain with
--last.

  - rewall why <program> works it out from the WFP rules, without events.
  - To turn it on, in an administrator console: netsh wfp set options netevents=on
",
    )
}
