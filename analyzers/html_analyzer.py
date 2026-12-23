"""Campos sensibles y destinos declarados en el HTML estático."""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import re
import unicodedata



@dataclass(frozen=True)
class Formulario:
    origen: str | None
    tiene_password: bool
    datos_financieros: bool = False
    destinos_botones: tuple[str | None, ...] = ()
    codigo_un_solo_uso: bool = False
    independiente: bool = False

    @property
    def sensible(self):
        return self.tiene_password or self.datos_financieros or self.codigo_un_solo_uso


_PASSWORD = re.compile(r'\b(password|passwd|contrasena|clave de acceso)\b')
_PERSONAL = re.compile(r'\b(celular|telefono|numero de linea)\b')
_CODIGO = re.compile(
    r'\b(otp|totp|one ?time (code|password|passcode)|verification code|'
    r'(codigo|clave|contrasena) (de (un solo uso|verificacion)|dinamic[oa])|'
    r'(2fa|mfa) code)\b'
)
_FINANZAS = re.compile(
    r'\b(cvv2?|cvc2?|iban|clabe|card ?number|cc ?(number|csc|exp)|'
    r'(credit|debit) card|routing number|bank account|account number|'
    r'(numero|titular) (de (la )?)?tarjeta|tarjeta de (credito|debito)|'
    r'(numero de cuenta|cuenta bancaria))\b'
)
_TOKENS_TARJETA = set('cc-name cc-given-name cc-additional-name cc-family-name cc-number '
                      'cc-exp cc-exp-month cc-exp-year cc-csc cc-type'.split())


def _tipos(texto):
    texto = re.sub(r'([a-z])([A-Z])', r'\1 \2', texto)
    texto = ''.join(c for c in unicodedata.normalize('NFKD', texto.casefold())
                    if not unicodedata.combining(c)).replace('_', ' ')
    texto = ' '.join(re.findall(r'\w+', texto))
    return {nombre for nombre, patron in (('password', _PASSWORD), ('finanzas', _FINANZAS), ('otp', _CODIGO),
                                          ('personal', _PERSONAL))
            if patron.search(texto)}


class FormulariosHTML:
    def __init__(self):
        self.forms = []
        self.ids = {}
        self.actual = None
        self.campos = []
        self.botones = []
        self.controles = []
        self.huellas = ()
        self.solicita_datos = False
        self.etiquetas = {}
        self.etiqueta = None
        self.texto = ''
        self.primero = set()
        self.numero_etiqueta = 0

    def inicio(self, tag, attrs):
        identificador = attrs.get('id')
        primero = bool(identificador and identificador not in self.primero)
        if primero:
            self.primero.add(identificador)
        if tag == 'form' and self.actual is None:
            self.actual = len(self.forms)
            self.forms.append((attrs.get('action'), attrs.get('method')))
            if primero:
                self.ids[identificador] = self.actual
        if tag == 'label':
            self.numero_etiqueta += 1
            self.etiqueta = ('id', attrs['for']) if 'for' in attrs else ('label', self.numero_etiqueta)
            self.texto = ''
        editable = (attrs.get("contenteditable") or "").lower() in {"true", "plaintext-only"}
        if "contenteditable" in attrs and not attrs["contenteditable"]:
            editable = True
        if (editable or (("-" in tag or tag in {"div", "span"}) and attrs.get("role") == "textbox"
                         and "tabindex" in attrs)) and not ({"aria-disabled", "aria-readonly", "aria-hidden"}
                                                           & {k for k,v in attrs.items() if v == "true"}):
            tag = "input"
        if tag not in {'input', 'select', 'textarea', 'button'} or 'disabled' in attrs:
            return
        propietario = (attrs['form'] or '') if 'form' in attrs else self.actual
        self.controles.append((propietario, (tag, *(attrs.get(k) or '' for k in (
            'type', 'name', 'id', 'autocomplete', 'formaction', 'formmethod', 'placeholder', 'aria-label')),
            'hidden' in attrs, 'readonly' in attrs)))
        tipo = (attrs.get('type') or '').lower()
        envio = (tag == 'button' and tipo not in {'button', 'reset'}) or (tag == 'input' and tipo in {'submit', 'image'})
        if envio and ('formaction' in attrs or 'formmethod' in attrs):
            accion = (attrs['formaction'] or '') if 'formaction' in attrs else None
            metodo = (attrs['formmethod'] or '') if 'formmethod' in attrs else None
            self.botones.append((propietario, accion, metodo))
        if tag == 'button' or (tag == 'input' and tipo not in {'', 'text', 'tel', 'number', 'password', 'search', 'email'}):
            return
        if 'readonly' in attrs or 'hidden' in attrs:
            return
        tipos = set()
        for clave in ('id', 'name', 'placeholder', 'aria-label'):
            if attrs.get(clave):
                tipos.update(_tipos(attrs[clave]))
        tokens = set((attrs.get('autocomplete') or '').lower().split())
        if tipo == 'password' or tokens & {'current-password', 'new-password'}:
            tipos.add('password')
        if tokens & _TOKENS_TARJETA:
            tipos.add('finanzas')
        if 'one-time-code' in tokens:
            tipos.add('otp')
        editable = tag == 'input' and tipo in ('', 'text', 'number', 'tel', 'password')
        self.campos.append((propietario, identificador if primero else None, self.etiqueta, tipos, editable))

    def datos(self, texto):
        if self.etiqueta is not None and len(self.texto) < 512:
            self.texto += texto[:512 - len(self.texto)]

    def fin(self, tag):
        if tag == 'form':
            self.actual = None
        if tag == 'label' and self.etiqueta is not None:
            self.etiquetas.setdefault(self.etiqueta, set()).update(_tipos(self.texto))
            self.etiqueta = None

    def resultados(self, url, base, referencia, origen):
        def propietario(ref):
            return self.ids.get(ref) if isinstance(ref, str) else ref

        def destino(accion, metodo):
            if (metodo or '').lower() == 'dialog':
                return None
            accion = (accion or '').strip()
            if not accion:
                return origen(url)
            return origen(referencia(base, accion))

        categorias = defaultdict(set)
        for ref, ident, etiqueta, tipos_campo, editable in self.campos:
            tipos = categorias[propietario(ref)]
            tipos.update(tipos_campo)
            etiquetas = set()
            if ident:
                etiquetas.update(self.etiquetas.get(('id', ident), ()))
            if etiqueta and etiqueta[0] == 'label':
                etiquetas.update(self.etiquetas.get(etiqueta, ()))
            tipos.update(etiquetas)
            if editable and etiquetas:
                self.solicita_datos = True
        alternativas = defaultdict(dict)
        for ref, accion, metodo in self.botones:
            indice = propietario(ref)
            if indice is not None:
                a, m = self.forms[indice]
                receptor = destino(a if accion is None else accion, m if metodo is None else metodo)
                alternativas[indice][receptor] = None
        resultado = []
        controles = defaultdict(list)
        for ref, caracteristicas in self.controles:
            controles[propietario(ref)].append(caracteristicas)
        huellas = []
        for indice, (accion, metodo) in enumerate(self.forms):
            # La huella sirve solo para comparar cambios, incluso dentro del mismo origen.
            objetivo = referencia(base, accion) if accion else url
            firma = (objetivo.partition('#')[0], (metodo or 'get').lower(),
                     sorted(controles[indice]))
            huellas.append(sha256(repr(firma).encode('utf-8', errors='replace')).digest())
            principal = destino(accion, metodo)
            opciones = alternativas[indice]
            opciones.pop(principal, None)
            tipos = categorias[indice]
            resultado.append(Formulario(principal, 'password' in tipos, 'finanzas' in tipos, tuple(opciones),
                                        codigo_un_solo_uso='otp' in tipos))
        # Los controles sin propietario carecen de un receptor HTML declarado.
        tipos = categorias[None]
        if tipos & {'password', 'otp', 'finanzas'}:
            resultado.append(Formulario(None, 'password' in tipos, 'finanzas' in tipos,
                                        codigo_un_solo_uso='otp' in tipos, independiente=True))
            huellas.append(sha256(repr(sorted(controles[None])).encode('utf-8', errors='replace')).digest())
        self.huellas = tuple(huellas)
        return tuple(resultado)
