#!/usr/bin/env python3
"""
Network Policy Manager - UPSM
Aplicación SDN para control de acceso basado en roles
TEL354 - Redes Definidas por Software
Autor: Gerardo Jose Rabanal Callirgos
Fecha: Octubre 2025
"""

import requests
import yaml
import sys
from typing import List, Dict, Optional

# ===== CONFIGURACIÓN GLOBAL =====
CONTROLLER_IP = '10.20.12.46'  
CONTROLLER_PORT = 8080
HEADERS = {'Content-type': 'application/json', 'Accept': 'application/json'}

# ===== CLASES =====

class Servicio:
    """Representa un servicio de red"""
    def __init__(self, nombre: str, protocolo: str, puerto: int):
        self.nombre = nombre
        self.protocolo = protocolo
        self.puerto = puerto
    
    def __str__(self):
        return f"{self.nombre} ({self.protocolo}/{self.puerto})"
    
    def __repr__(self):
        return self.__str__()


class Servidor:
    """Representa un servidor con sus servicios"""
    def __init__(self, nombre: str, ip: str):
        self.nombre = nombre
        self.ip = ip
        self.servicios: List[Servicio] = []
    
    def agregar_servicio(self, servicio: Servicio):
        self.servicios.append(servicio)
    
    def buscar_servicio(self, nombre_servicio: str) -> Optional[Servicio]:
        """Busca un servicio por nombre"""
        for servicio in self.servicios:
            if servicio.nombre.lower() == nombre_servicio.lower():
                return servicio
        return None
    
    def __str__(self):
        return f"{self.nombre} ({self.ip})"


class Alumno:
    """Representa un alumno con su MAC"""
    def __init__(self, nombre: str, codigo: str, mac: str):
        self.nombre = nombre
        self.codigo = codigo
        self.mac = mac.lower()  # Normalizar a minúsculas
    
    def __str__(self):
        return f"{self.nombre} ({self.codigo}) - MAC: {self.mac}"


class Curso:
    """Representa un curso con alumnos y servidores permitidos"""
    def __init__(self, codigo: str, nombre: str, estado: str = "INACTIVO"):
        self.codigo = codigo
        self.nombre = nombre
        self.estado = estado
        self.alumnos: List[str] = []  # Códigos de alumnos
        self.servidores_permitidos: Dict[str, List[str]] = {}  # {nombre_servidor: [servicios]}
    
    def agregar_alumno(self, codigo_alumno: str):
        if codigo_alumno not in self.alumnos:
            self.alumnos.append(codigo_alumno)
            return True
        return False
    
    def remover_alumno(self, codigo_alumno: str):
        if codigo_alumno in self.alumnos:
            self.alumnos.remove(codigo_alumno)
            return True
        return False
    
    def agregar_servidor(self, nombre_servidor: str, servicios: List[str]):
        self.servidores_permitidos[nombre_servidor] = servicios
    
    def tiene_acceso_a_servicio(self, nombre_servidor: str, nombre_servicio: str) -> bool:
        """Verifica si el curso permite acceso a un servicio específico"""
        if nombre_servidor in self.servidores_permitidos:
            return nombre_servicio.lower() in [s.lower() for s in self.servidores_permitidos[nombre_servidor]]
        return False
    
    def __str__(self):
        return f"{self.codigo} - {self.nombre} ({self.estado})"


class Conexion:
    """Representa una conexión activa entre alumno y servidor"""
    def __init__(self, handler: str, alumno_codigo: str, alumno_mac: str, 
                 servidor_nombre: str, servidor_ip: str, servicio_nombre: str, 
                 protocolo: str, puerto: int):
        self.handler = handler
        self.alumno_codigo = alumno_codigo
        self.alumno_mac = alumno_mac
        self.servidor_nombre = servidor_nombre
        self.servidor_ip = servidor_ip
        self.servicio_nombre = servicio_nombre
        self.protocolo = protocolo
        self.puerto = puerto
        self.ruta = []
        self.flow_cookies = []  # Para rastrear los flows instalados
    
    def __str__(self):
        return f"[{self.handler}] {self.alumno_codigo} -> {self.servidor_nombre}:{self.servicio_nombre}"


# ===== FUNCIONES DE API REST =====

def get_attachment_points(mac: str) -> Optional[List[Dict]]:
    """Encuentra el punto de conexión para una MAC"""
    url = f"http://{CONTROLLER_IP}:{CONTROLLER_PORT}/wm/device/"
    try:
        response = requests.get(url, headers=HEADERS, timeout=5)
        if response.status_code == 200:
            devices = response.json()
            if isinstance(devices, dict):
                devices = devices.get('devices', [])
            for device in devices:
                device_macs = [m.lower() for m in device.get('mac', [])]
                if mac.lower() in device_macs:
                    return device.get('attachmentPoint', [])
        return None
    except requests.exceptions.RequestException as e:
        print(f"✗ Error al consultar dispositivos: {e}")
        return None


def get_route(src_dpid: str, src_port: int, dst_dpid: str, dst_port: int) -> Optional[List]:
    """Calcula la ruta entre dos puntos"""
    url = f"http://{CONTROLLER_IP}:{CONTROLLER_PORT}/wm/topology/route/{src_dpid}/{src_port}/{dst_dpid}/{dst_port}/json"
    try:
        response = requests.get(url, headers=HEADERS, timeout=5)
        if response.status_code == 200:
            return response.json()
        return None
    except requests.exceptions.RequestException as e:
        print(f"✗ Error al calcular ruta: {e}")
        return None


def instalar_flow(switch_dpid: str, flow_data: Dict) -> bool:
    """Instala un flow entry en un switch usando Static Flow Pusher"""
    url = f"http://{CONTROLLER_IP}:{CONTROLLER_PORT}/wm/staticflowpusher/json"
    try:
        response = requests.post(url, json=flow_data, headers=HEADERS, timeout=10)
        return response.status_code == 200
    except requests.exceptions.RequestException as e:
        print(f"✗ Error al instalar flow: {e}")
        return False


def eliminar_flow(flow_name: str) -> bool:
    """Elimina un flow entry por nombre"""
    url = f"http://{CONTROLLER_IP}:{CONTROLLER_PORT}/wm/staticflowpusher/json"
    flow_data = {"name": flow_name}
    try:
        response = requests.delete(url, json=flow_data, headers=HEADERS, timeout=10)
        return response.status_code == 200
    except requests.exceptions.RequestException as e:
        print(f"✗ Error al eliminar flow: {e}")
        return False


def build_route(conexion: Conexion, ruta: List[Dict], alumno_mac: str, servidor_mac: str) -> bool:
    """
    Construye e instala los flows bidireccionales para una conexión
    Incluye flows para ARP, protocolo especificado en ambas direcciones
    """
    if not ruta:
        print("✗ No se puede construir ruta: ruta vacía")
        return False
    
    handler = conexion.handler
    flows_instalados = []
    
    try:
        # Para cada salto en la ruta, instalar flows bidireccionales
        for i, hop in enumerate(ruta):
            switch_dpid = hop['switch']
            out_port = hop['port']
            
            # =====  FLOWS PARA TRÁFICO HOST -> SERVIDOR =====
            
            # Flow 1: ARP Request (Host -> Servidor)
            flow_name_arp_fwd = f"{handler}_arp_fwd_{i}"
            flow_arp_fwd = {
                "switch": switch_dpid,
                "name": flow_name_arp_fwd,
                "cookie": f"0x{hash(handler) & 0xFFFFFFFF:08x}",
                "priority": "32768",
                "eth_type": "0x0806",  # ARP
                "eth_src": alumno_mac,
                "eth_dst": "ff:ff:ff:ff:ff:ff",  # Broadcast
                "active": "true",
                "actions": f"output={out_port}"
            }
            
            # Determinar puerto de entrada para el siguiente hop
            if i == 0:
                # Primer switch: añadir match de puerto de entrada
                alumno_ap = get_attachment_points(alumno_mac)
                if alumno_ap:
                    in_port = alumno_ap[0]['port']
                    flow_arp_fwd["in_port"] = str(in_port)
            
            if not instalar_flow(switch_dpid, flow_arp_fwd):
                raise Exception(f"Fallo al instalar {flow_name_arp_fwd}")
            flows_instalados.append(flow_name_arp_fwd)
            
            # Flow 2: Tráfico de datos (Host -> Servidor)
            flow_name_data_fwd = f"{handler}_data_fwd_{i}"
            flow_data_fwd = {
                "switch": switch_dpid,
                "name": flow_name_data_fwd,
                "cookie": f"0x{hash(handler) & 0xFFFFFFFF:08x}",
                "priority": "32768",
                "eth_type": "0x0800",  # IPv4
                "eth_src": alumno_mac,
                "eth_dst": servidor_mac,
                "ipv4_src": "",  # Se puede especificar si se conoce
                "ipv4_dst": conexion.servidor_ip,
                "ip_proto": "0x06" if conexion.protocolo == "TCP" else "0x11",  # TCP o UDP
                "tcp_dst" if conexion.protocolo == "TCP" else "udp_dst": str(conexion.puerto),
                "active": "true",
                "actions": f"output={out_port}"
            }
            
            if i == 0 and alumno_ap:
                flow_data_fwd["in_port"] = str(in_port)
            
            if not instalar_flow(switch_dpid, flow_data_fwd):
                raise Exception(f"Fallo al instalar {flow_name_data_fwd}")
            flows_instalados.append(flow_name_data_fwd)
        
        # ===== FLOWS PARA TRÁFICO SERVIDOR -> HOST (REVERSA) =====
        
        # Recorrer la ruta en reversa
        for i, hop in enumerate(reversed(ruta)):
            switch_dpid = hop['switch']
            # Para la ruta de regreso, necesitamos el puerto del salto anterior
            if i < len(ruta) - 1:
                out_port = ruta[len(ruta) - i - 2]['port']
            else:
                # Último switch en reversa: enviar al puerto del alumno
                alumno_ap = get_attachment_points(alumno_mac)
                if alumno_ap:
                    out_port = alumno_ap[0]['port']
                else:
                    raise Exception("No se encontró punto de conexión del alumno")
            
            # Flow 3: ARP Reply (Servidor -> Host)
            flow_name_arp_rev = f"{handler}_arp_rev_{i}"
            flow_arp_rev = {
                "switch": switch_dpid,
                "name": flow_name_arp_rev,
                "cookie": f"0x{hash(handler) & 0xFFFFFFFF:08x}",
                "priority": "32768",
                "eth_type": "0x0806",
                "eth_src": servidor_mac,
                "eth_dst": alumno_mac,
                "active": "true",
                "actions": f"output={out_port}"
            }
            
            if not instalar_flow(switch_dpid, flow_arp_rev):
                raise Exception(f"Fallo al instalar {flow_name_arp_rev}")
            flows_instalados.append(flow_name_arp_rev)
            
            # Flow 4: Tráfico de datos (Servidor -> Host)
            flow_name_data_rev = f"{handler}_data_rev_{i}"
            flow_data_rev = {
                "switch": switch_dpid,
                "name": flow_name_data_rev,
                "cookie": f"0x{hash(handler) & 0xFFFFFFFF:08x}",
                "priority": "32768",
                "eth_type": "0x0800",
                "eth_src": servidor_mac,
                "eth_dst": alumno_mac,
                "ipv4_src": conexion.servidor_ip,
                "ip_proto": "0x06" if conexion.protocolo == "TCP" else "0x11",
                "tcp_src" if conexion.protocolo == "TCP" else "udp_src": str(conexion.puerto),
                "active": "true",
                "actions": f"output={out_port}"
            }
            
            if not instalar_flow(switch_dpid, flow_data_rev):
                raise Exception(f"Fallo al instalar {flow_name_data_rev}")
            flows_instalados.append(flow_name_data_rev)
        
        # Guardar los flows instalados en la conexión
        conexion.flow_cookies = flows_instalados
        conexion.ruta = ruta
        
        print(f"✓ Ruta instalada exitosamente ({len(flows_instalados)} flows)")
        return True
        
    except Exception as e:
        print(f"✗ Error al construir ruta: {e}")
        # Limpiar flows parcialmente instalados
        for flow_name in flows_instalados:
            eliminar_flow(flow_name)
        return False


# ===== SISTEMA DE GESTIÓN =====

class NetworkDatabase:
    """Gestiona el estado de la aplicación"""
    def __init__(self):
        self.alumnos: Dict[str, Alumno] = {}
        self.cursos: Dict[str, Curso] = {}
        self.servidores: Dict[str, Servidor] = {}
        self.conexiones: Dict[str, Conexion] = {}
        self.contador_handler = 1
    
    def generar_handler(self) -> str:
        """Genera un identificador único para una conexión"""
        handler = f"CON{self.contador_handler:04d}"
        self.contador_handler += 1
        return handler
    
    def importar_yaml(self, filename: str) -> bool:
        """Importa datos desde archivo YAML"""
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)
            
            # Limpiar datos actuales
            self.alumnos.clear()
            self.cursos.clear()
            self.servidores.clear()
            
            # Importar alumnos
            for alumno_data in data.get('alumnos', []):
                alumno = Alumno(
                    nombre=alumno_data['nombre'],
                    codigo=str(alumno_data['codigo']),
                    mac=alumno_data['mac']
                )
                self.alumnos[alumno.codigo] = alumno
            
            # Importar servidores y servicios
            for srv_data in data.get('servidores', []):
                servidor = Servidor(
                    nombre=srv_data['nombre'],
                    ip=srv_data['ip']
                )
                for svc_data in srv_data.get('servicios', []):
                    servicio = Servicio(
                        nombre=svc_data['nombre'],
                        protocolo=svc_data['protocolo'],
                        puerto=svc_data['puerto']
                    )
                    servidor.agregar_servicio(servicio)
                self.servidores[servidor.nombre] = servidor
            
            # Importar cursos
            for curso_data in data.get('cursos', []):
                curso = Curso(
                    codigo=curso_data['codigo'],
                    nombre=curso_data['nombre'],
                    estado=curso_data.get('estado', 'INACTIVO')
                )
                
                # Agregar alumnos al curso
                for codigo_alumno in curso_data.get('alumnos', []):
                    curso.agregar_alumno(str(codigo_alumno))
                
                # Agregar servidores permitidos
                for srv_data in curso_data.get('servidores', []):
                    nombre_srv = srv_data['nombre']
                    servicios = srv_data.get('servicios_permitidos', [])
                    curso.agregar_servidor(nombre_srv, servicios)
                
                self.cursos[curso.codigo] = curso
            
            print(f"\n✓ Datos importados exitosamente desde '{filename}'")
            print(f"  • {len(self.alumnos)} alumnos")
            print(f"  • {len(self.cursos)} cursos")
            print(f"  • {len(self.servidores)} servidores")
            return True
            
        except FileNotFoundError:
            print(f"\n✗ Error: No se encontró el archivo '{filename}'")
            return False
        except Exception as e:
            print(f"\n✗ Error al importar: {e}")
            return False
    
    def validar_acceso(self, codigo_alumno: str, nombre_servidor: str, nombre_servicio: str) -> tuple:
        """
        Valida si un alumno tiene acceso a un servicio
        Retorna (autorizado: bool, mensaje: str, curso: Curso|None)
        """
        # Verificar que el alumno existe
        if codigo_alumno not in self.alumnos:
            return (False, f"Alumno con código {codigo_alumno} no existe", None)
        
        # Verificar que el servidor existe
        if nombre_servidor not in self.servidores:
            return (False, f"Servidor '{nombre_servidor}' no existe", None)
        
        # Verificar que el servicio existe en el servidor
        servidor = self.servidores[nombre_servidor]
        servicio = servidor.buscar_servicio(nombre_servicio)
        if not servicio:
            return (False, f"Servicio '{nombre_servicio}' no existe en '{nombre_servidor}'", None)
        
        # Buscar un curso que autorice el acceso
        for curso in self.cursos.values():
            # Debe estar DICTANDO
            if curso.estado != "DICTANDO":
                continue
            
            # El alumno debe estar matriculado
            if codigo_alumno not in curso.alumnos:
                continue
            
            # El curso debe permitir ese servicio en ese servidor
            if curso.tiene_acceso_a_servicio(nombre_servidor, nombre_servicio):
                return (True, f"Acceso autorizado via curso {curso.codigo}", curso)
        
        return (False, "No tiene autorización: no está matriculado en ningún curso activo con acceso a este servicio", None)
    
    def crear_conexion(self, codigo_alumno: str, nombre_servidor: str, nombre_servicio: str) -> tuple:
        """
        Crea una conexión si el alumno está autorizado
        Retorna (exito: bool, mensaje: str, handler: str|None)
        """
        # Validar acceso
        autorizado, mensaje, curso = self.validar_acceso(codigo_alumno, nombre_servidor, nombre_servicio)
        if not autorizado:
            return (False, f"✗ Acceso denegado: {mensaje}", None)
        
        # Obtener objetos
        alumno = self.alumnos[codigo_alumno]
        servidor = self.servidores[nombre_servidor]
        servicio = servidor.buscar_servicio(nombre_servicio)
        
        # Obtener puntos de conexión
        print(f"\n🔍 Buscando punto de conexión del alumno (MAC: {alumno.mac})...")
        alumno_ap = get_attachment_points(alumno.mac)
        if not alumno_ap:
            return (False, f"✗ No se pudo encontrar al alumno en la red. ¿Está conectado?", None)
        
        print(f"✓ Alumno encontrado en switch {alumno_ap[0]['switchDPID']}, puerto {alumno_ap[0]['port']}")
        
        # Obtener MAC del servidor
        print(f"🔍 Buscando servidor (IP: {servidor.ip})...")
        servidor_ap = None
        # Buscar el servidor por IP en la lista de dispositivos
        url = f"http://{CONTROLLER_IP}:{CONTROLLER_PORT}/wm/device/"
        try:
            response = requests.get(url, headers=HEADERS, timeout=5)
            if response.status_code == 200:
                devices = response.json()
                if isinstance(devices, dict):
                    devices = devices.get('devices', [])
                for device in devices:
                    if servidor.ip in device.get('ipv4', []):
                        servidor_ap = device.get('attachmentPoint', [])
                        servidor_mac = device.get('mac', [])[0] if device.get('mac') else None
                        break
        except:
            pass
        
        if not servidor_ap or not servidor_mac:
            return (False, f"✗ No se pudo encontrar al servidor en la red. ¿Está encendido? ¿Se hizo ping?", None)
        
        print(f"✓ Servidor encontrado en switch {servidor_ap[0]['switchDPID']}, puerto {servidor_ap[0]['port']}")
        
        # Calcular ruta
        print(f"🔍 Calculando ruta...")
        ruta = get_route(
            alumno_ap[0]['switchDPID'], alumno_ap[0]['port'],
            servidor_ap[0]['switchDPID'], servidor_ap[0]['port']
        )
        
        if not ruta:
            return (False, f"✗ No se pudo calcular la ruta entre alumno y servidor", None)
        
        print(f"✓ Ruta calculada: {len(ruta)} saltos")
        
        # Crear objeto Conexion
        handler = self.generar_handler()
        conexion = Conexion(
            handler=handler,
            alumno_codigo=codigo_alumno,
            alumno_mac=alumno.mac,
            servidor_nombre=nombre_servidor,
            servidor_ip=servidor.ip,
            servicio_nombre=nombre_servicio,
            protocolo=servicio.protocolo,
            puerto=servicio.puerto
        )
        
        # Instalar flows
        print(f"📡 Instalando flows en los switches...")
        if build_route(conexion, ruta, alumno.mac, servidor_mac):
            self.conexiones[handler] = conexion
            return (True, f"✓ Conexión '{handler}' creada exitosamente", handler)
        else:
            return (False, f"✗ Error al instalar flows en la red", None)
    
    def eliminar_conexion(self, handler: str) -> tuple:
        """Elimina una conexión por su handler"""
        if handler not in self.conexiones:
            return (False, f"✗ No existe conexión con handler '{handler}'")
        
        conexion = self.conexiones[handler]
        
        # Eliminar todos los flows
        print(f"🗑️  Eliminando flows de la conexión...")
        flows_eliminados = 0
        for flow_name in conexion.flow_cookies:
            if eliminar_flow(flow_name):
                flows_eliminados += 1
        
        # Eliminar de la base de datos
        del self.conexiones[handler]
        
        return (True, f"✓ Conexión '{handler}' eliminada ({flows_eliminados} flows removidos)")


# ===== MENÚS =====

def menu_importar(db: NetworkDatabase):
    """Menú de importación"""
    print("\n" + "="*60)
    print("IMPORTAR DATOS")
    print("="*60)
    filename = input("\nIngrese el nombre del archivo YAML: ").strip()
    if filename:
        db.importar_yaml(filename)
    input("\nPresione Enter para continuar...")


def menu_alumnos(db: NetworkDatabase):
    """Menú de gestión de alumnos"""
    while True:
        print("\n" + "="*60)
        print("GESTIÓN DE ALUMNOS")
        print("="*60)
        print("\n1) Crear alumno")
        print("2) Listar alumnos")
        print("3) Mostrar detalle")
        print("4) Actualizar")
        print("5) Borrar")
        print("6) Volver")
        print("\n>>> ", end="")
        
        opcion = input().strip()
        
        if opcion == '1':
            # Crear alumno
            print("\n--- Crear Nuevo Alumno ---")
            nombre = input("Nombre completo: ").strip()
            codigo = input("Código de alumno: ").strip()
            mac = input("Dirección MAC: ").strip()
            
            if codigo in db.alumnos:
                print(f"\n✗ Ya existe un alumno con código {codigo}")
            else:
                alumno = Alumno(nombre, codigo, mac)
                db.alumnos[codigo] = alumno
                print(f"\n✓ Alumno '{nombre}' creado exitosamente")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '2':
            # Listar alumnos
            print("\n--- Lista de Alumnos ---")
            if not db.alumnos:
                print("No hay alumnos registrados.")
            else:
                print(f"\n{'Código':<12} {'Nombre':<30} {'MAC'}")
                print("-" * 60)
                for alumno in db.alumnos.values():
                    print(f"{alumno.codigo:<12} {alumno.nombre:<30} {alumno.mac}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '3':
            # Mostrar detalle
            codigo = input("\nIngrese código del alumno: ").strip()
            if codigo in db.alumnos:
                alumno = db.alumnos[codigo]
                print(f"\n--- Detalles del Alumno ---")
                print(f"Nombre: {alumno.nombre}")
                print(f"Código: {alumno.codigo}")
                print(f"MAC: {alumno.mac}")
                
                # Mostrar cursos en los que está matriculado
                cursos_matriculado = [c for c in db.cursos.values() if codigo in c.alumnos]
                if cursos_matriculado:
                    print(f"\nCursos matriculados:")
                    for curso in cursos_matriculado:
                        print(f"  • {curso.codigo} - {curso.nombre} ({curso.estado})")
            else:
                print(f"\n✗ No existe alumno con código {codigo}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '6':
            break


def menu_cursos(db: NetworkDatabase):
    """Menú de gestión de cursos"""
    while True:
        print("\n" + "="*60)
        print("GESTIÓN DE CURSOS")
        print("="*60)
        print("\n1) Crear curso")
        print("2) Listar cursos")
        print("3) Mostrar detalle")
        print("4) Actualizar (agregar/eliminar alumno)")
        print("5) Borrar")
        print("6) Volver")
        print("\n>>> ", end="")
        
        opcion = input().strip()
        
        if opcion == '2':
            # Listar cursos
            print("\n--- Lista de Cursos ---")
            if not db.cursos:
                print("No hay cursos registrados.")
            else:
                print(f"\n{'Código':<10} {'Nombre':<40} {'Estado'}")
                print("-" * 65)
                for curso in db.cursos.values():
                    print(f"{curso.codigo:<10} {curso.nombre:<40} {curso.estado}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '3':
            # Mostrar detalle
            codigo = input("\nIngrese código del curso: ").strip()
            if codigo in db.cursos:
                curso = db.cursos[codigo]
                print(f"\n--- Detalles del Curso ---")
                print(f"Código: {curso.codigo}")
                print(f"Nombre: {curso.nombre}")
                print(f"Estado: {curso.estado}")
                
                print(f"\nAlumnos matriculados ({len(curso.alumnos)}):")
                for cod_alumno in curso.alumnos:
                    if cod_alumno in db.alumnos:
                        alumno = db.alumnos[cod_alumno]
                        print(f"  • {cod_alumno} - {alumno.nombre}")
                    else:
                        print(f"  • {cod_alumno} (no encontrado)")
                
                print(f"\nServidores y servicios permitidos:")
                for nombre_srv, servicios in curso.servidores_permitidos.items():
                    print(f"  • {nombre_srv}")
                    for servicio in servicios:
                        print(f"      - {servicio}")
            else:
                print(f"\n✗ No existe curso con código {codigo}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '4':
            # Actualizar - agregar/remover alumno
            codigo_curso = input("\nIngrese código del curso: ").strip()
            if codigo_curso not in db.cursos:
                print(f"\n✗ No existe curso con código {codigo_curso}")
            else:
                curso = db.cursos[codigo_curso]
                print(f"\nCurso: {curso.nombre}")
                print("1) Agregar alumno")
                print("2) Remover alumno")
                sub_op = input(">>> ").strip()
                
                if sub_op == '1':
                    codigo_alumno = input("Código del alumno a agregar: ").strip()
                    if codigo_alumno not in db.alumnos:
                        print(f"\n✗ No existe alumno con código {codigo_alumno}")
                    elif curso.agregar_alumno(codigo_alumno):
                        print(f"\n✓ Alumno {codigo_alumno} agregado al curso {codigo_curso}")
                    else:
                        print(f"\n! El alumno ya estaba en el curso")
                
                elif sub_op == '2':
                    codigo_alumno = input("Código del alumno a remover: ").strip()
                    if curso.remover_alumno(codigo_alumno):
                        print(f"\n✓ Alumno {codigo_alumno} removido del curso {codigo_curso}")
                    else:
                        print(f"\n✗ El alumno no estaba en el curso")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '6':
            break


def menu_servidores(db: NetworkDatabase):
    """Menú de gestión de servidores"""
    while True:
        print("\n" + "="*60)
        print("GESTIÓN DE SERVIDORES")
        print("="*60)
        print("\n1) Crear servidor")
        print("2) Listar servidores")
        print("3) Mostrar detalle")
        print("4) Actualizar")
        print("5) Borrar")
        print("6) Volver")
        print("\n>>> ", end="")
        
        opcion = input().strip()
        
        if opcion == '2':
            # Listar servidores
            print("\n--- Lista de Servidores ---")
            if not db.servidores:
                print("No hay servidores registrados.")
            else:
                print(f"\n{'Nombre':<20} {'IP'}")
                print("-" * 40)
                for servidor in db.servidores.values():
                    print(f"{servidor.nombre:<20} {servidor.ip}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '3':
            # Mostrar detalle
            nombre = input("\nIngrese nombre del servidor: ").strip()
            if nombre in db.servidores:
                servidor = db.servidores[nombre]
                print(f"\n--- Detalles del Servidor ---")
                print(f"Nombre: {servidor.nombre}")
                print(f"IP: {servidor.ip}")
                
                print(f"\nServicios ofrecidos ({len(servidor.servicios)}):")
                for servicio in servidor.servicios:
                    print(f"  • {servicio}")
            else:
                print(f"\n✗ No existe servidor con nombre '{nombre}'")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '6':
            break


def menu_conexiones(db: NetworkDatabase):
    """Menú de gestión de conexiones"""
    while True:
        print("\n" + "="*60)
        print("GESTIÓN DE CONEXIONES")
        print("="*60)
        print("\n1) Crear conexión")
        print("2) Listar conexiones")
        print("3) Mostrar detalle")
        print("4) Recalcular ruta")
        print("5) Actualizar")
        print("6) Borrar conexión")
        print("7) Volver")
        print("\n>>> ", end="")
        
        opcion = input().strip()
        
        if opcion == '1':
            # Crear conexión
            print("\n--- Crear Nueva Conexión ---")
            codigo_alumno = input("Código del alumno: ").strip()
            nombre_servidor = input("Nombre del servidor: ").strip()
            nombre_servicio = input("Nombre del servicio: ").strip()
            
            exito, mensaje, handler = db.crear_conexion(codigo_alumno, nombre_servidor, nombre_servicio)
            print(f"\n{mensaje}")
            if exito:
                print(f"Handler asignado: {handler}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '2':
            # Listar conexiones
            print("\n--- Lista de Conexiones Activas ---")
            if not db.conexiones:
                print("No hay conexiones activas.")
            else:
                print(f"\n{'Handler':<10} {'Alumno':<12} {'Servidor':<20} {'Servicio'}")
                print("-" * 70)
                for conexion in db.conexiones.values():
                    print(f"{conexion.handler:<10} {conexion.alumno_codigo:<12} {conexion.servidor_nombre:<20} {conexion.servicio_nombre}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '3':
            # Mostrar detalle (mostrar ruta)
            handler = input("\nIngrese handler de la conexión: ").strip()
            if handler in db.conexiones:
                conexion = db.conexiones[handler]
                print(f"\n--- Detalles de la Conexión {handler} ---")
                print(f"Alumno: {conexion.alumno_codigo} (MAC: {conexion.alumno_mac})")
                print(f"Servidor: {conexion.servidor_nombre} (IP: {conexion.servidor_ip})")
                print(f"Servicio: {conexion.servicio_nombre} ({conexion.protocolo}/{conexion.puerto})")
                
                if conexion.ruta:
                    print(f"\nRuta ({len(conexion.ruta)} saltos):")
                    for i, hop in enumerate(conexion.ruta, 1):
                        print(f"  {i}. Switch: {hop['switch']}, Puerto: {hop['port']}")
                
                print(f"\nFlows instalados: {len(conexion.flow_cookies)}")
            else:
                print(f"\n✗ No existe conexión con handler '{handler}'")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '6':
            # Borrar conexión
            handler = input("\nIngrese handler de la conexión a eliminar: ").strip()
            exito, mensaje = db.eliminar_conexion(handler)
            print(f"\n{mensaje}")
            
            input("\nPresione Enter para continuar...")
        
        elif opcion == '7':
            break


def menu_principal(db: NetworkDatabase):
    """Bucle principal del menú"""
    while True:
        print("\n" + "="*60)
        print("# Network Policy Manager")
        print("="*60)
        print("\nSeleccione una opción:\n")
        print("1) Importar")
        print("2) Exportar")
        print("3) Cursos")
        print("4) Alumnos")
        print("5) Servidores")
        print("6) Políticas")
        print("7) Conexiones")
        print("8) Salir")
        print("\n>>> ", end="")
        
        opcion = input().strip()
        
        if opcion == '1':
            menu_importar(db)
        elif opcion == '3':
            menu_cursos(db)
        elif opcion == '4':
            menu_alumnos(db)
        elif opcion == '5':
            menu_servidores(db)
        elif opcion == '7':
            menu_conexiones(db)
        elif opcion == '8':
            print("\n¡Hasta luego!")
            sys.exit(0)
        else:
            print("\n✗ Opción inválida o no implementada")


# ===== FUNCIÓN PRINCIPAL =====

def main():
    """Función principal del programa"""
    # Crear instancia de la base de datos
    db = NetworkDatabase()
    
    # Iniciar menú principal
    try:
        menu_principal(db)
    except KeyboardInterrupt:
        print("\n\n¡Programa interrumpido!")
        sys.exit(0)


if __name__ == "__main__":
    main()
