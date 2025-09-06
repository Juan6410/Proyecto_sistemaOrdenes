from datetime import datetime, timedelta
from typing import Dict, List, Optional
import hashlib


class Usuario:
    """Clase para representar un usuario del sistema"""
    def __init__(self, id_usuario, nombre_usuario, es_admin=False):
        self.id_usuario = id_usuario
        self.nombre_usuario = nombre_usuario
        self.es_admin = es_admin


class Orden:
    """Clase para representar una orden"""
    def __init__(self, id_orden, usuario, datos_orden):
        self.id_orden = id_orden
        self.usuario = usuario
        self.datos_orden = datos_orden
        self.fecha_creacion = datetime.now()


class SolicitudOrden:
    """Clase que encapsula una solicitud de orden"""
    def __init__(self, ip, username=None, password=None, datos=None):
        self.ip = ip
        self.username = username
        self.password = password
        self.datos = datos or {}
        self.timestamp = datetime.now()
        self.usuario_autenticado = None  # Se llena después de autenticar
        
    def generar_hash(self):
        """Genera un hash para identificar solicitudes iguales (para el cache)"""
        texto = f"{self.username}-{str(self.datos)}"
        return hashlib.md5(texto.encode()).hexdigest()


class RespuestaOrden:
    """Clase para la respuesta del sistema"""
    def __init__(self, exitosa, mensaje="", orden=None):
        self.exitosa = exitosa
        self.mensaje = mensaje
        self.orden = orden
        self.desde_cache = False


USUARIOS_BD = {
    "admin": {"password": "admin123", "es_admin": True, "id": "1"},
    "usuario1": {"password": "pass123", "es_admin": False, "id": "2"},
    "usuario2": {"password": "pass456", "es_admin": False, "id": "3"}
}


class Handler:
    def __init__(self):
        self.siguiente = None
    
    def establecer_siguiente(self, handler):
        self.siguiente = handler
        return handler
    
    def manejar(self, solicitud):
        """Método principal que maneja la solicitud"""
        pass



class HandlerAutenticacion(Handler):
    """Handler que verifica las credenciales del usuario"""
    
    def manejar(self, solicitud):
        print("\n[AUTENTICACIÓN] Verificando credenciales...")
        
        # Verificar si el usuario existe y la contraseña es correcta
        if solicitud.username in USUARIOS_BD:
            usuario_info = USUARIOS_BD[solicitud.username]
            if usuario_info["password"] == solicitud.password:
                # Crear objeto usuario y agregarlo a la solicitud
                solicitud.usuario_autenticado = Usuario(
                    usuario_info["id"],
                    solicitud.username,
                    usuario_info["es_admin"]
                )
                print(f"Usuario {solicitud.username} autenticado correctamente")
                
                # Pasar al siguiente handler
                if self.siguiente:
                    return self.siguiente.manejar(solicitud)
                else:
                    return RespuestaOrden(True, "Autenticado exitosamente")
            else:
                print("Contraseña incorrecta")
                return RespuestaOrden(False, "Credenciales incorrectas")
        else:
            print("Usuario no encontrado")
            return RespuestaOrden(False, "Usuario no existe")


class HandlerAutorizacion(Handler):
    """Handler que verifica los permisos del usuario"""
    
    def manejar(self, solicitud):
        print("\n[AUTORIZACIÓN] Verificando permisos...")
        
        if solicitud.usuario_autenticado:
            usuario = solicitud.usuario_autenticado
            
            # Los administradores tienen acceso total
            if usuario.es_admin:
                print(f" Usuario {usuario.nombre_usuario} tiene permisos de ADMINISTRADOR")
            else:
                print(f" Usuario {usuario.nombre_usuario} tiene permisos ESTÁNDAR")
            
            # Continuar con el siguiente handler
            if self.siguiente:
                return self.siguiente.manejar(solicitud)
            else:
                return RespuestaOrden(True, "Autorizado")
        else:
            print("✗ No hay usuario autenticado")
            return RespuestaOrden(False, "No autorizado")


class HandlerSanitizacion(Handler):
    """Handler que limpia los datos de entrada para evitar inyecciones"""
    
    def manejar(self, solicitud):
        print("\n[SANITIZACIÓN] Limpiando datos de entrada...")
        
        # Limpiar datos peligrosos
        if solicitud.datos:
            datos_limpios = {}
            for clave, valor in solicitud.datos.items():
                if isinstance(valor, str):
                    valor_limpio = valor.replace("<", "").replace(">", "")
                    valor_limpio = valor_limpio.replace("script", "")
                    valor_limpio = valor_limpio.replace("'", "").replace('"', "")
                    datos_limpios[clave] = valor_limpio
                else:
                    datos_limpios[clave] = valor
            
            solicitud.datos = datos_limpios
            print("Datos sanitizados correctamente")
        
        if self.siguiente:
            return self.siguiente.manejar(solicitud)
        else:
            return RespuestaOrden(True, "Datos limpios")


class HandlerProteccionFuerzaBruta(Handler):
    """Handler que protege contra ataques de fuerza bruta"""
    
    def __init__(self):
        super().__init__()
        self.intentos_fallidos = {}  # IP -> lista de timestamps
        self.MAX_INTENTOS = 3
        self.VENTANA_TIEMPO = 300  # 5 minutos en segundos
    
    def manejar(self, solicitud):
        print("\n[ANTI-FUERZA-BRUTA] Verificando intentos desde IP...")
        
        ip = solicitud.ip
        ahora = datetime.now()
        
        # Limpiar intentos viejos
        if ip in self.intentos_fallidos:
            intentos_recientes = []
            for intento in self.intentos_fallidos[ip]:
                tiempo_transcurrido = (ahora - intento).total_seconds()
                if tiempo_transcurrido < self.VENTANA_TIEMPO:
                    intentos_recientes.append(intento)
            self.intentos_fallidos[ip] = intentos_recientes
            
            # Verificar si está bloqueado
            if len(self.intentos_fallidos[ip]) >= self.MAX_INTENTOS:
                print(f"IP {ip} bloqueada por múltiples intentos fallidos")
                return RespuestaOrden(False, "Demasiados intentos fallidos. Intente más tarde")
        
        print(f"IP {ip} puede continuar")
        
        # Guardar resultado para registrar si falla
        resultado = None
        if self.siguiente:
            resultado = self.siguiente.manejar(solicitud)
        else:
            resultado = RespuestaOrden(True, "IP verificada")
        
        # Si falló la autenticación, registrar el intento
        if not resultado.exitosa and "incorrec" in resultado.mensaje.lower():
            if ip not in self.intentos_fallidos:
                self.intentos_fallidos[ip] = []
            self.intentos_fallidos[ip].append(ahora)
            print(f"  Intento fallido registrado para IP {ip}")
        
        return resultado


class HandlerCache(Handler):
    """Handler que maneja el cache de respuestas"""
    
    def __init__(self):
        super().__init__()
        self.cache = {}  # hash -> respuesta
        self.tiempos_cache = {}  # hash -> timestamp
        self.DURACION_CACHE = 600  # 10 minutos
    
    def manejar(self, solicitud):
        print("\n[CACHE] Verificando cache...")
        
        hash_solicitud = solicitud.generar_hash()
        ahora = datetime.now()
        
        # Verificar si existe en cache y no ha expirado
        if hash_solicitud in self.cache:
            tiempo_cache = self.tiempos_cache[hash_solicitud]
            tiempo_transcurrido = (ahora - tiempo_cache).total_seconds()
            
            if tiempo_transcurrido < self.DURACION_CACHE:
                print("Respuesta encontrada en cache!")
                respuesta = self.cache[hash_solicitud]
                respuesta.desde_cache = True
                return respuesta
            else:
                # Cache expirado, eliminar
                del self.cache[hash_solicitud]
                del self.tiempos_cache[hash_solicitud]
                print("Cache expirado, procesando solicitud...")
        else:
            print("No hay cache, procesando solicitud...")
        
        # No hay cache válido, procesar normalmente
        if self.siguiente:
            respuesta = self.siguiente.manejar(solicitud)
            
            # Si fue exitosa, guardar en cache
            if respuesta.exitosa:
                self.cache[hash_solicitud] = respuesta
                self.tiempos_cache[hash_solicitud] = ahora
                print("Respuesta guardada en cache")
            
            return respuesta
        else:
            return RespuestaOrden(True, "Sin cache")


# ========== SISTEMA DE ÓRDENES ==========

class SistemaOrdenes:
    """Sistema principal que procesa las órdenes"""
    
    def __init__(self):
        self.ordenes = []
        self.contador_ordenes = 1
    
    def procesar_orden(self, solicitud):
        """Crea una nueva orden"""
        print("\n[SISTEMA] Creando orden...")
        
        id_orden = f"ORD-{self.contador_ordenes:04d}"
        orden = Orden(id_orden, solicitud.usuario_autenticado, solicitud.datos)
        self.ordenes.append(orden)
        self.contador_ordenes += 1
        
        print(f"Orden {id_orden} creada exitosamente")
        return orden


# ========== CLIENTE PRINCIPAL ==========

class ClienteOrdenes:
    """Cliente que coordina todo el proceso"""
    
    def __init__(self):
        self.sistema_ordenes = SistemaOrdenes()
        
        self.handler_fuerza_bruta = HandlerProteccionFuerzaBruta()
        self.handler_cache = HandlerCache()
        self.handler_auth = HandlerAutenticacion()
        self.handler_authz = HandlerAutorizacion()
        self.handler_sanitizacion = HandlerSanitizacion()
        
        # cadena de responsabilidad
        self.handler_fuerza_bruta.establecer_siguiente(self.handler_cache)
        self.handler_cache.establecer_siguiente(self.handler_auth)
        self.handler_auth.establecer_siguiente(self.handler_authz)
        self.handler_authz.establecer_siguiente(self.handler_sanitizacion)
        
        self.primer_handler = self.handler_fuerza_bruta
    
    def realizar_orden(self, ip, username, password, datos_orden):
        """Método principal para realizar una orden"""
        
        print("\n" + "="*50)
        print(f"NUEVA SOLICITUD DE ORDEN")
        print(f"Usuario: {username} | IP: {ip}")
        print("="*50)
        
        solicitud = SolicitudOrden(ip, username, password, datos_orden)
        
        respuesta = self.primer_handler.manejar(solicitud)
        
        if respuesta.exitosa and not respuesta.desde_cache:
            orden = self.sistema_ordenes.procesar_orden(solicitud)
            respuesta.orden = orden
            respuesta.mensaje = f"Orden {orden.id_orden} creada exitosamente!"
        
        print("\n" + "-"*50)
        if respuesta.exitosa:
            if respuesta.desde_cache:
                print("RESPUESTA DESDE CACHE")
            else:
                print("SOLICITUD EXITOSA")
        else:
            print("SOLICITUD RECHAZADA")
        print(f"Mensaje: {respuesta.mensaje}")
        print("-"*50)
        
        return respuesta


# ========== PRUEBAS DEL SISTEMA ==========

def main():
    print("SISTEMA DE ÓRDENES EN LÍNEA")

    
    cliente = ClienteOrdenes()
    
    # PRUEBA 1: Usuario normal exitoso
    print("\n\n PRUEBA 1: Usuario normal - Primera orden")
    cliente.realizar_orden(
        ip="192.168.1.10",
        username="usuario1",
        password="pass123",
        datos_orden={
            "producto": "Laptop",
            "cantidad": 1,
            "precio": 1000
        }
    )
    
    # PRUEBA 2: Misma orden pero desde el cache)
    print("\n\n PRUEBA 2: Misma orden (esperando cache)")
    cliente.realizar_orden(
        ip="192.168.1.10",
        username="usuario1",
        password="pass123",
        datos_orden={
            "producto": "Laptop",
            "cantidad": 1,
            "precio": 1000
        }
    )
    
    # PRUEBA 3: Usuario administrador
    print("\n\n PRUEBA 3: Usuario administrador")
    cliente.realizar_orden(
        ip="192.168.1.20",
        username="admin",
        password="admin123",
        datos_orden={
            "producto": "Servidor",
            "cantidad": 1,
            "precio": 5000
        }
    )
    
    # PRUEBA 4: Contraseña incorrecta
    print("\n\n PRUEBA 4: Contraseña incorrecta")
    cliente.realizar_orden(
        ip="192.168.1.30",
        username="usuario1",
        password="mal_password",
        datos_orden={
            "producto": "Mouse",
            "cantidad": 1,
            "precio": 20
        }
    )
    
    # PRUEBA 5: Ataque de fuerza bruta
    print("\n\n PRUEBA 5: Simulación de ataque de fuerza bruta")
    ip_atacante = "192.168.1.99"
    
    for i in range(4):
        print(f"\n--- Intento {i+1} ---")
        cliente.realizar_orden(
            ip=ip_atacante,
            username="admin",
            password=f"intento{i}",
            datos_orden={"producto": "test", "cantidad": 1}
        )
    
    # PRUEBA 6: Datos con código malicioso
    print("\n\n PRUEBA 6: Sanitización de datos peligrosos")
    cliente.realizar_orden(
        ip="192.168.1.40",
        username="usuario2",
        password="pass456",
        datos_orden={
            "producto": "<script>alert('hack')</script>Tablet",
            "cantidad": 1,
            "comentario": "Entregar en <img src='x' onerror='alert(1)'>"
        }
    )
    
    print("\n\n" + "="*50)
    print("PRUEBAS COMPLETADAS")
    print("="*50)


if __name__ == "__main__":
    main()