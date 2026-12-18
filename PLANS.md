# PLANS.md — Requisitos, hoja de ruta y decisiones

> Se completa en `prompts/03-plan.md`. Hasta entonces, la referencia es
> `prompts/especificacion.md`.

## Objetivo

**ReWALL**: un cortafuegos de aplicaciones para Windows 10 22H2 y Windows 11 actual, escrito
completamente en Rust, rápido y ligero. Su función propia: cuando un programa no tiene
internet, explica qué lo bloquea y de quién es esa regla, aunque no sea de ReWALL, y ofrece
darle acceso aunque ya esté bloqueado.

## Requisitos

*(Pendiente: prompt 03).*

## Especificación del diagnóstico

*(Pendiente: prompt 03. Criterio de aceptación: el caso amwall descrito en
`prompts/especificacion.md`).*

## Arquitectura

*(Pendiente: prompt 03, a partir de la investigación del prompt 02).*

## Decisiones abiertas

1. Framework de interfaz: Win32 nativo con el crate `windows`, egui o Slint. Se elegirá con
   un prototipo que mida RAM y tiempo de arranque.
2. Instalador y desinstalador; firma del ejecutable.
3. Cómo "permitir aunque esté bloqueado". El arbitraje ya está investigado (`SKILLS.md`, "WFP:
   arbitraje y API", apartado "Desbloquear"). Falta decidir el peso de la subcapa de ReWALL y
   comprobar los casos con un test de administrador en sesión dinámica.
4. Si el proveedor de ReWALL lleva el `serviceName` de su servicio: así BFE no aplicaría sus
   filtros persistentes si el servicio deja de arrancar solo (ver `SKILLS.md`).

## Decisiones tomadas

| Fecha | Decisión | Motivo |
| --- | --- | --- |
| 2026-12-18 | Todo el código propio en Rust y **sin driver de kernel** (solo la API de usuario de WFP) | Rendimiento, bajo consumo y no tener que firmar drivers |
| 2026-12-18 | Repositorio privado `BRKS3C/ReWALL`, trabajo en ramas y fusión a `main` solo con tests verdes | Misma forma de trabajar que ProDOCS |
| 2026-12-18 | Desinstalar ReWALL borra todos sus objetos de WFP; nunca se tocan filtros ajenos sin confirmación y sin copia | Lección del incidente con amwall y simplewall |

## Fases (propuesta)

1. Diagnóstico de solo lectura (`rewall why`).
2. Servicio y avisos de bloqueo.
3. Reglas propias, primero en sesión dinámica y después persistentes.
4. "Permitir aunque esté bloqueado" frente a reglas ajenas.
5. Interfaz completa e instalador con desinstalación limpia.
