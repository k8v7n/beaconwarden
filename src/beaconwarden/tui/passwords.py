"""Password Security: evaluar y generar contraseñas. Nada se guarda ni se registra."""

import string

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Footer, Input, Label, Static, Switch, TabbedContent, TabPane

from beaconwarden.domain.passwords import (
    AMBIGUOUS,
    SPEEDS,
    SYMBOLS,
    Assessment,
    assess,
    crack_time,
    generate,
    generate_phrase,
)
from beaconwarden.i18n import _
from beaconwarden.sources.wordlists import common_passwords, spanish_words
from beaconwarden.tui.screens import ModuleScreen

_GROUPS = (
    ("lower", _("Minúsculas"), string.ascii_lowercase),
    ("upper", _("Mayúsculas"), string.ascii_uppercase),
    ("digits", _("Cifras"), string.digits),
    ("symbols", _("Símbolos"), SYMBOLS),
)


class PasswordsScreen(ModuleScreen):
    def __init__(self) -> None:
        super().__init__()
        self._generated = ""

    def compose(self) -> ComposeResult:
        with TabbedContent(id="passwords"):
            with TabPane(_("Evaluar"), id="tab-assess"), VerticalScroll():
                yield Static(
                    _("Escribe la contraseña de tu red. No sale de este equipo ni se guarda."),
                    classes="hint",
                )
                yield Input(password=True, max_length=64, id="secret")
                with Horizontal(classes="field"):
                    yield Label(_("Mostrar lo que escribo"))
                    yield Switch(id="reveal")
                yield Static(id="assessment")
            with TabPane(_("Generar"), id="tab-generate"), VerticalScroll():
                with Horizontal(classes="field"):
                    yield Label(_("Longitud (8 a 63)"))
                    yield Input("20", type="integer", max_length=2, id="length")
                with Horizontal(classes="options"):
                    for id_, name, _characters in _GROUPS:
                        yield Label(name)
                        yield Switch(True, id=id_)
                with Horizontal(classes="field"):
                    yield Label(_("Evitar I, l, 1, O y 0"))
                    yield Switch(True, id="clear")
                with Horizontal(classes="buttons"):
                    yield Button(_("Contraseña"), variant="primary", id="make-password")
                    yield Button(_("Frase de 7 palabras"), id="make-phrase")
                    yield Button(_("Copiar"), id="copy", disabled=True)
                yield Static(id="generated", markup=False)
                yield Static(id="generated-info", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#secret").focus()

    def on_unmount(self) -> None:
        # Python no garantiza borrar la memoria, pero no se conserva ninguna referencia.
        self._generated = ""

    @on(Switch.Changed, "#reveal")
    def _reveal(self, event: Switch.Changed) -> None:
        self.query_one("#secret", Input).password = not event.value

    @on(Input.Changed, "#secret")
    def _assess(self, event: Input.Changed) -> None:
        self.query_one("#assessment", Static).update(
            _report(assess(event.value, common_passwords())) if event.value else ""
        )

    @on(Button.Pressed, "#make-password")
    @on(Input.Submitted, "#length")
    def _make_password(self) -> None:
        excluded = AMBIGUOUS if self.query_one("#clear", Switch).value else ""
        groups = [
            "".join(c for c in characters if c not in excluded)
            for id_, _name, characters in _GROUPS
            if self.query_one(f"#{id_}", Switch).value
        ]
        length = self.query_one("#length", Input).value
        try:
            self._show(*generate(int(length) if length.isdigit() else 0, groups))
        except ValueError as error:
            self.notify(str(error), severity="warning", markup=False)

    @on(Button.Pressed, "#make-phrase")
    def _make_phrase(self) -> None:
        self._show(*generate_phrase(7, spanish_words()))

    def _show(self, password: str, bits: float) -> None:
        self._generated = password
        self.query_one("#generated", Static).update(password)
        self.query_one("#generated-info", Static).update(
            _("{n} caracteres, {bits:.0f} bits al azar. {times}").format(
                n=len(password), bits=bits, times=_times(bits)
            )
        )
        self.query_one("#copy", Button).disabled = False

    @on(Button.Pressed, "#copy")
    def _copy(self) -> None:
        self.app.copy_to_clipboard(self._generated)
        self.notify(
            _(
                "Enviada al portapapeles, si tu terminal lo permite. "
                "El historial de Windows puede guardarla."
            ),
            severity="warning",
        )


def _report(result: Assessment) -> Content:
    filled = min(20, round(result.bits / 5))
    color = (
        "$text-error"
        if result.bits < 55
        else "$text-warning"
        if result.bits < 70
        else "$text-success"
    )
    lines = [
        Content.styled(f"{'█' * filled}{'░' * (20 - filled)}  {result.level}", color),
        Content(_("Resistencia estimada: {n:.0f} bits").format(n=result.bits)),
        Content(_times(result.bits)),
    ]
    for title, items in ((_("Puntos débiles"), result.problems), (_("Consejos"), result.advice)):
        if items:
            lines += [Content(""), Content.styled(title, "b $primary")]
            lines += [Content(f"  • {item}") for item in items]
    lines += [
        Content(""),
        Content.styled(
            _(
                "Es una estimación: no reconoce nombres propios, tu dirección ni otros datos "
                "personales, que un atacante sí probaría."
            ),
            "$text-muted",
        ),
    ]
    return Content("\n").join(lines)


def _times(bits: float) -> str:
    return _("Tiempo medio para adivinarla sin conexión: {times}.").format(
        times="; ".join(f"{name}, {crack_time(bits, speed)}" for name, speed in SPEEDS)
    )
