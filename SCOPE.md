# Scope and safe use

This repository is a **CPU microarchitecture research demo**. It shows how
Spectre variants work on the author's own machine. Each variant is a lab
exercise, not an attack tool.

Rules:

- Run it only on hardware you own or have written permission to test.
- Every PoC touches only its own memory inside one user-space process. It
  does not attack other processes, the kernel, or any network target.
- It is not a tool for attacking other people or systems.
- If you reuse or extend this code, keep it lab-only and document your scope.
