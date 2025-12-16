# Auditoría Ética y Fortificación de Redes Inalámbricas 802.11

**Versión 1.0**

### **Capítulo 1: Fundamentos y Marco Ético de la Auditoría Inalámbrica**

#### **1.1. Introducción a la Cátedra**

Este material presenta una cátedra intensiva sobre las técnicas de auditoría de redes Wi-Fi, el estándar de facto para la conectividad inalámbrica, definido por la norma **IEEE 802.11**. El dominio de esta disciplina es de una relevancia capital en el ecosistema digital contemporáneo, donde el espectro electromagnético se ha convertido en una extensión invisible pero tangible de nuestras redes corporativas y personales.

El propósito fundamental de este contenido es forjar **"arquitectos de la defensa"**. Para ello, es imperativo abordar el pensamiento de un adversario, el uso de sus herramientas y la comprensión de sus metodologías. Esta inmersión en las tácticas ofensivas no es un fin en sí mismo, sino el medio indispensable para comprender las debilidades inherentes a la tecnología. En consecuencia, el objetivo final es la construcción de defensas digitales robustas, resilientes e inexpugnables. Cada comando ejecutado y cada paquete capturado debe ser analizado bajo el prisma de la mitigación: "¿Cuál es la falla de diseño o configuración que permite esta acción y cómo puede ser corregida sistémicamente?".

Esta disciplina, conocida como "pentesting" o pruebas de penetración, es análoga a la labor de un ingeniero civil que somete un puente a pruebas de estrés. La intención no es la destrucción, sino el descubrimiento de límites y puntos de fallo para poder reforzar la estructura antes de que una catástrofe ocurra. El profesional de la ciberseguridad actúa como ese ingeniero para la infraestructura digital inalámbrica, validando la seguridad antes de que un adversario real la ponga a prueba.

#### **1.2. El Marco Regulatorio y Ético: La Brújula del Profesional**

Antes de ejecutar cualquier herramienta, es fundamental establecer un marco de operación legal y deontológico. Toda acción de auditoría debe estar supeditada a una **autorización explícita, documentada y firmada** por el propietario de la infraestructura a evaluar. Este documento, conocido formalmente como "Reglas de Enfrentamiento" (Rules of Engagement), es el contrato que legitima la actividad. Define con precisión el alcance (qué redes y sistemas están incluidos), los horarios permitidos para las pruebas (para minimizar el impacto operativo), los sistemas excluidos y los contactos de emergencia. Operar fuera de estos márgenes no es pentesting; es un delito informático tipificado en la mayoría de las legislaciones del mundo.

Para dar estructura a la auditoría, se utiliza como referencia la norma **ISO/IEC 27001**, el estándar internacional para la implementación de un Sistema de Gestión de la Seguridad de la Información (SGSI). Esta norma no es una guía técnica, sino un marco de gestión basado en el riesgo que ayuda a las organizaciones a proteger su información de manera sistemática. Dos de sus controles de seguridad, listados en el Anexo A, son de particular interés para nuestra materia:

* **Control A.13.1.1 (Control de redes):** Este control exige que las redes estén adecuadamente gestionadas y controladas para proteger la información en los sistemas y aplicaciones. Desde una perspectiva de auditoría, este control nos obliga a verificar la existencia y eficacia de:
    * **Un inventario de activos de red:** ¿La organización conoce cada Punto de Acceso (AP), switch y router en su red?
    * **Políticas de configuración segura (bastionado):** ¿Se aplican configuraciones de seguridad robustas a todos los dispositivos de red?
    * **Capacidades de monitoreo continuo:** ¿Existen mecanismos para detectar actividades anómalas o no autorizadas en la red?
    * **Mecanismos de cifrado:** ¿Se asegura que los datos en tránsito estén protegidos mediante algoritmos de cifrado fuertes y actualizados?

* **Control A.13.1.3 (Segregación en las redes):** Este control requiere la división de las redes en dominios o zonas de seguridad. El objetivo estratégico es simple y profundo: **contener el daño**. Si un atacante compromete un segmento de la red (por ejemplo, la red Wi-Fi de invitados), los controles de segregación deben impedir que pueda pivotar o moverse lateralmente hacia segmentos más críticos (como la red corporativa interna o la red de servidores). La implementación técnica de este control es, comúnmente, a través de **VLANs (Virtual Local Area Networks)**, respaldadas por Listas de Control de Acceso (ACLs) en routers y firewalls.

La labor del auditor es, por tanto, verificar la correcta implementación de estos controles y evidenciar, mediante ataques controlados, las consecuencias de su ausencia o de una configuración deficiente, traduciendo un riesgo técnico en un impacto tangible para el negocio.

#### **1.3. El Mapa del Adversario: Introduciendo el Framework MITRE ATT&CK®**

Para contextualizar las técnicas que se presentarán, se introduce el framework **MITRE ATT&CK® (Adversarial Tactics, Techniques, and Common Knowledge)**. Esta no es una norma de cumplimiento, sino una base de conocimiento global, curada y de acceso público, sobre las Tácticas, Técnicas y Procedimientos (TTPs) utilizados por los ciberadversarios en el mundo real.

* **Tácticas:** Representan el objetivo táctico del adversario, el "porqué" de una acción. Hay 14 tácticas en la versión actual de ATT&CK para Empresas, como `Reconnaissance` (Reconocimiento), `Initial Access` (Acceso Inicial) y `Lateral Movement` (Movimiento Lateral).
* **Técnicas:** Representan el "cómo" un adversario logra una táctica. Por ejemplo, dentro de la táctica de `Initial Access`, una técnica podría ser `Brute Force` (Fuerza Bruta).
* **Procedimientos:** Describen la implementación específica de una técnica por un grupo de adversarios. Por ejemplo, usar la herramienta `Aircrack-ng` con un diccionario personalizado para realizar un ataque contra una red WPA2 es un procedimiento específico de la técnica `Brute Force`.

Las acciones de auditoría descritas en esta cátedra pueden y deben mapearse a este framework. El escaneo de redes con `airodump-ng` corresponde a la técnica **T1040: Network Sniffing**, que forma parte de la táctica **TA0043: Reconnaissance**. El intento de descifrar una clave WPA2 es una ejecución de **T1110: Brute Force** para lograr **TA0001: Initial Access**. Este ejercicio de mapeo permite al profesional trascender de la ejecución de un comando a la comprensión de su implicancia estratégica en una cadena de ataque completa (kill chain), y ayuda a comunicar los hallazgos en un lenguaje universalmente comprendido por la industria.

### **Capítulo 2: El Arsenal del Auditor: Herramientas para el Análisis del Espectro Inalámbrico**

Un artesano es tan bueno como sus herramientas, pero un maestro artesano conoce cada una de ellas a la perfección, sabe cuál usar en cada momento y por qué. El arsenal del auditor se compone de tres herramientas primordiales, cada una con una filosofía de uso distinta.

#### **2.1. El Estándar de la Industria: La Suite Aircrack-ng**

Este es el **"bisturí"** del auditor. Un conjunto de herramientas de línea de comandos, modulares e interdependientes, que permiten una interacción precisa y granular con el espectro 802.11. Su poder reside en el control total que otorgan al operador. Sus componentes clave son:

* **airmon-ng:** El gestor de interfaces de red. Su función principal es poner las tarjetas de red inalámbricas en **"modo monitor"**. En su modo de operación normal ("managed mode"), una tarjeta Wi-Fi está asociada a una red y su firmware ignora todos los paquetes que no estén dirigidos a su propia dirección MAC. En modo monitor, la tarjeta se desasocia de cualquier red y se convierte en un sensor promiscuo: su radio captura y pasa a la CPU *todas* las tramas 802.11 que estén a su alcance, sin importar su destinatario. `airmon-ng` también ayuda a identificar y detener procesos del sistema operativo que compiten por el control del dispositivo, como NetworkManager.
* **airodump-ng:** El radar y sniffer del auditor. Una vez en modo monitor, `airodump-ng` es la herramienta que sintoniza la radio para escuchar el espectro. Su función es doble:
    1.  **Descubrimiento:** Escanea los canales Wi-Fi para descubrir Puntos de Acceso y los clientes conectados a ellos, mostrando información vital en tiempo real.
    2.  **Captura:** Puede fijarse en un canal y BSSID específico para capturar todo el tráfico de esa red y guardarlo en un archivo de captura de paquetes (formato `pcap`, con extensión `.cap`) para su posterior análisis.
* **aireplay-ng:** La herramienta de inyección de paquetes. Mientras `airodump-ng` es pasiva (solo escucha), `aireplay-ng` es activa (transmite). Su función es construir y enviar tramas 802.11 específicas para provocar una reacción en la red. Su uso más común es el **ataque de desautenticación**, donde falsifica tramas para forzar a un cliente a desconectarse y reconectarse, permitiendo capturar el valioso "handshake" de WPA2.
* **aircrack-ng:** El motor de criptoanálisis offline. Una vez que se han capturado los datos necesarios, `aircrack-ng` entra en acción. No interactúa con la red; trabaja localmente utilizando la potencia del CPU para romper el cifrado. Para WEP, analiza los paquetes para encontrar debilidades estadísticas en el cifrado RC4. Para WPA/WPA2, realiza ataques de diccionario o de fuerza bruta contra el handshake capturado.

**Filosofía de uso:** Aircrack-ng es la herramienta del artesano. Se elige cuando se necesita un control absoluto sobre cada paso del proceso, para solucionar problemas complejos, para escenarios de auditoría muy específicos o para aprender los fundamentos del protocolo 802.11 desde sus cimientos.

#### **2.2. El Analizador Forense: Wireshark**

Este es el **"microscopio electrónico"**. Wireshark es el analizador de protocolos de red más famoso y potente del mundo. No es una herramienta de ataque; es una herramienta de análisis y diagnóstico increíblemente profunda.

* **Principio de Operación:** Wireshark utiliza "disectores" de protocolos, que son módulos de código que entienden la estructura de un protocolo de red específico (como TCP, DNS, o en nuestro caso, 802.11). Cuando se le proporciona un archivo `.cap`, aplica el disector 802.11 para interpretar el flujo de bytes y presentarlo de una manera estructurada y legible para el ser humano, campo por campo.
* **¿Por qué usarlo?:** Permite abrir los archivos `.cap` generados por `airodump-ng` y decodificar cada trama 802.11, mostrando cada campo y cada bit de información. Con Wireshark, es posible:
    * **Visualizar el "Four-Way Handshake":** Ver los cuatro paquetes EAPOL-Key que componen el handshake, analizando sus campos para entender visualmente por qué la falta de uno de ellos hace imposible el descifrado.
    * **Inspeccionar Tramas de Gestión:** Analizar las tramas "Beacon" que anuncian la red, las tramas de "Probe Request/Response" que usan los clientes para descubrir redes, y las tramas de "Authentication" y "Association".
    * **Filtrar Conversaciones:** Aislar el tráfico entre el AP y un cliente específico para entender su comportamiento.
    * **Diagnosticar Fallos:** Si un ataque no funciona, Wireshark es la herramienta definitiva para entender por qué. ¿La trama de desautenticación se envió correctamente? ¿El cliente respondió como se esperaba?

**Filosofía de uso:** Wireshark se elige cuando la respuesta no es un "sí" o un "no", sino un "porqué". Es la herramienta del forense digital y del ingeniero de redes que necesita entender el comportamiento del protocolo al más bajo nivel posible.

#### **2.3. El Vigilante Pasivo: Kismet**

Este es el **"radar de vigilancia de largo alcance"** y sistema de alerta temprana. Kismet es mucho más que un simple sniffer; es una plataforma completa para el descubrimiento, la visualización y la detección de intrusiones en redes inalámbricas.

* **Principio de Operación:** Kismet opera con una arquitectura cliente-servidor. El servidor de Kismet se ejecuta en la máquina con el adaptador inalámbrico y es responsable de controlar el hardware, realizar el salto de canales y procesar los paquetes. Luego, se puede interactuar con los datos a través de una interfaz web, lo que permite un análisis mucho más rico y visual.
* **¿Por qué usarlo?:** La principal diferencia con `airodump-ng` radica en su método de escaneo. Mientras `airodump-ng` se fija en un canal, Kismet utiliza una técnica llamada **"channel hopping"** (salto de canales). Salta rápidamente entre todos los canales de las bandas de 2.4 GHz y 5 GHz, construyendo una imagen completa y continua de todo el espectro inalámbrico a su alrededor. Sus ventajas son:
    * **Descubrimiento Exhaustivo:** Es mucho más eficaz para encontrar todas las redes en un área, incluyendo aquellas que operan en canales menos comunes.
    * **Detección de Redes Ocultas:** Es la herramienta por excelencia para descubrir redes que no emiten su nombre (SSID oculto) mediante la captura de las tramas de "Probe Request" de los clientes que buscan conectarse a ellas.
    * **Sistema de Detección de Intrusiones (IDS):** Kismet puede detectar eventos sospechosos, como la aparición de un Punto de Acceso no autorizado (Rogue AP), ataques de desautenticación en curso, o suplantaciones de MAC.
    * **Huella Pasiva:** Su modo de operación principal es completamente pasivo. No transmite nada, lo que lo hace indetectable.

**Filosofía de uso:** Kismet es la herramienta del estratega y del defensor. Se elige para la fase de reconocimiento inicial de una auditoría a gran escala (ej: un campus universitario o un edificio corporativo) para obtener una inteligencia completa del entorno. También es la herramienta de elección para el monitoreo de seguridad continuo, actuando como un centinela que vigila el espectro en busca de amenazas.

### **Capítulo 3: Configuración del Laboratorio de Análisis ("War Room") en un Entorno Nativo**

La teoría sin práctica es estéril. Se procede a configurar el laboratorio. Esta sección es la más crítica para el éxito práctico de la cátedra, y cada paso debe ser ejecutado con precisión.

#### **3.1. Justificación del Entorno Nativo**

Para esta cátedra, se operará en una instalación nativa de **Ubuntu 24.04 LTS**. Si bien las máquinas virtuales y los contenedores son herramientas valiosas, en el ámbito de la auditoría inalámbrica presentan un desafío significativo: la **abstracción de hardware**. El hipervisor o el motor de contenedores gestiona el acceso al hardware físico, y pasar el control directo de un adaptador Wi-Fi USB a un entorno virtual de manera que soporte el modo monitor y la inyección de paquetes puede ser problemático y propenso a errores.

Al operar de forma nativa, el profesional se enfrenta a la realidad de la gestión de controladores (drivers) y la manipulación de interfaces de red a bajo nivel. Aprender a compilar un driver desde el código fuente, a gestionar módulos del kernel y a resolver dependencias es una competencia fundamental que distingue a un técnico que sigue tutoriales de un verdadero ingeniero de ciberseguridad.

#### **3.2. El Componente Crítico: El Adaptador y su Controlador**

El adaptador de batalla será el **TP-Link TL-WN722N en sus versiones v2/v3**, el cual está basado en el chipset **Realtek RTL8188EUS**. Este chipset presenta un desafío académico interesante: los controladores incluidos por defecto en el kernel de Linux (in-tree drivers) a menudo carecen de las capacidades plenas de inyección de paquetes y modo monitor. Por tanto, se debe compilar e instalar un controlador modificado desde su código fuente (out-of-tree driver).

**Procedimiento Detallado de Instalación del Controlador:**

1.  **Instalación de Dependencias Críticas:** Antes de poder construir el controlador, se necesitan las herramientas adecuadas.
    * `build-essential`: Un metapaquete que instala el compilador de C/C++ (`gcc`/`g++`) y otras herramientas necesarias para compilar software.
    * `linux-headers-$(uname -r)`: Proporciona los archivos de cabecera del kernel de Linux. Son esenciales para que el nuevo módulo de controlador pueda "enlazar" y comunicarse correctamente con el kernel. `$(uname -r)` es un comando que inserta dinámicamente la versión actual del kernel.
    * `dkms` (Dynamic Kernel Module Support): Esta es una herramienta crucial. Sin ella, cada vez que el sistema actualice el kernel, el controlador compilado manualmente dejaría de funcionar. DKMS se encarga de recompilar e instalar automáticamente el módulo del controlador para cada nueva versión del kernel.
    * `git`: El sistema de control de versiones que se usará para descargar el código fuente del controlador.
    * `bc`: Una calculadora de precisión arbitraria, requerida por algunos scripts de compilación.
    * **Ejecución:** Abrir una terminal (`Ctrl+Alt+T`) y ejecutar el siguiente comando. Se pedirá la contraseña de superusuario.
        ```bash
        sudo apt update && sudo apt install -y linux-headers-$(uname -r) build-essential dkms git bc
        ```

2.  **Clonación del Repositorio del Controlador:** Se descargará el código fuente de un repositorio mantenido por la comunidad de Aircrack-ng, que ha sido parcheado específicamente para mejorar el soporte de modo monitor e inyección.
    * **Ejecución:**
        ```bash
        git clone [https://github.com/aircrack-ng/rtl8812au.git](https://github.com/aircrack-ng/rtl8812au.git)
        cd rtl8812au
        ```

3.  **Compilación e Instalación vía DKMS:** El repositorio contiene un script que automatiza el proceso. Este script copiará los fuentes a la ubicación correcta, creará un archivo de configuración para DKMS y luego le pedirá a DKMS que construya e instale el módulo.
    * **Ejecución:**
        ```bash
        sudo ./dkms-install.sh
        ```

4.  **Verificación y Carga del Módulo:** Aunque DKMS debería cargarlo, se puede verificar y hacerlo manualmente si es necesario.
    * **Ejecución:**
        ```bash
        # Primero, se verifica si el módulo ya está cargado en memoria
        lsmod | grep 8812au
        
        # Si el comando anterior no devuelve nada, se carga el módulo manualmente
        sudo modprobe 8812au
        
        # Ahora, se verifica la interfaz de red. Conecte su adaptador USB ahora.
        iwconfig
        ```
    * **Evidencia (Captura de Pantalla):** La salida de `iwconfig` es la prueba definitiva. Debería mostrar una nueva interfaz inalámbrica (por ejemplo, `wlan0`, `wlan1`).

#### **3.3. Preparación del Sistema Operativo**

Con el controlador en su lugar, se instalan y configuran las herramientas del arsenal.

1.  **Instalación de las Herramientas del Arsenal:**
    * **Ejecución:**
        ```bash
        sudo apt install -y aircrack-ng wireshark kismet
        ```

2.  **Configuración de Permisos para Wireshark:** Por razones de seguridad, Wireshark no permite la captura de paquetes al ejecutarse como un usuario normal por defecto. El usuario debe ser agregado al grupo `wireshark`.
    * **Ejecución:**
        ```bash
        # Este primer comando mostrará un diálogo de configuración en la terminal.
        # Seleccionar 'Yes' para permitir que los no-superusuarios capturen paquetes.
        sudo dpkg-reconfigure wireshark-common
        
        # Ahora, se agrega el usuario actual al grupo 'wireshark'.
        sudo usermod -aG wireshark $USER
        ```
    * **ACCIÓN CRÍTICA:** Los cambios de grupo en Linux no se aplican a la sesión actual. **Se debe cerrar la sesión del escritorio y volver a iniciarla** para que estos permisos tengan efecto.

3.  **Habilitación del Modo Monitor (El Ritual Previo al Ataque):**
    * **Paso 1: Detener procesos conflictivos.** Servicios como `NetworkManager` y `wpa_supplicant` gestionan constantemente las interfaces Wi-Fi. Esto interfiere con el control manual. `airmon-ng` puede identificar y detener estos procesos.
        ```bash
        sudo airmon-ng check kill
        ```
    * **Paso 2: Iniciar el modo monitor.** Este comando crea una nueva **interfaz virtual** (típicamente llamada `wlan0mon`) que operará en modo monitor.
        ```bash
        sudo airmon-ng start wlan0  # Reemplace wlan0 con el nombre de su interfaz si es diferente
        ```
    * **Paso 3: Verificación final.**
        ```bash
        iwconfig
        ```
    * **Evidencia (Captura de Pantalla):** La salida de `iwconfig` es la confirmación final de que el laboratorio está operativo. Debería ver claramente la nueva interfaz `wlan0mon` y, junto a ella, la línea `Mode:Monitor`.

### **Capítulo 4: Fase I - Reconocimiento Pasivo y Mapeo del Espectro (Método Manual)**

Con el laboratorio operativo, se inicia la primera fase de la auditoría: el reconocimiento. Esta fase es **pasiva**, lo que significa que solo se escucha, no se transmite. El objetivo es construir un mapa de inteligencia del espectro electromagnético sin alertar a nadie de la presencia del auditor.

**Herramienta de elección:** `airodump-ng`

**Comando de ejecución:**
```bash
sudo airodump-ng wlan0mon
