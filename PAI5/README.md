# PAI-5 · RedTeam Pro — Security Team 20 (ST-20)

Evaluación de seguridad ofensiva (Red Team) sobre Metasploitable2 en laboratorio aislado.
Metodología NIST SP 800-115 · Mapeo MITRE ATT&CK.

Equipo: Francisco Javier Rodríguez Martín · Ricardo Guisado Arenas · Álvaro Morillo Navajas

## Contenido
- `PAI5-ST20-Memoria-Tecnica.docx` — memoria técnica conjunta (todas las fases en un único documento).
- `evidencias/01-reconocimiento/` — logs, capturas y SHA-256 de la fase de reconocimiento.
- `evidencias/02-explotacion/` — logs, scripts .rc y SHA-256 de la fase de explotación.
- `evidencias/03-escalada-postexplotacion/` — logs, script de escalada y SHA-256 de escalada y post-explotación.
- `scripts/` — scripts y configuraciones reunidos (.rc de Metasploit y escalada NFS).

## Estado
- Memoria conjunta con las capturas de reconocimiento y explotación ya incrustadas.
- Pendiente: insertar las dos capturas reales del Rol C (Figuras 16 y 17), validar los logs
  de escalada/post-explotación en la ejecución real del laboratorio y recalcular su SHA-256.
- Entregable final (`PAI5-ST20.zip`): exportar la memoria a PDF (cuerpo ≤ 20 páginas, sin portada,
  índice, referencias ni anexos) y comprobar que no queda ninguna credencial en claro.
