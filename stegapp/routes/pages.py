"""HTML page routes."""

from __future__ import annotations

from flask import Blueprint, current_app, redirect, render_template

pages_bp = Blueprint("pages", __name__)


@pages_bp.get("/")
def index():
    return render_template(
        "index.html",
        active="home",
        samples=current_app.extensions["samples"],
    )


@pages_bp.get("/encode")
def encode():
    return render_template(
        "encode.html",
        active="encode",
        samples=current_app.extensions["samples"],
    )


@pages_bp.get("/decode")
def decode():
    return render_template("decode.html", active="decode")


@pages_bp.get("/how-it-works")
def how_it_works():
    return render_template("how_it_works.html", active="how")


@pages_bp.get("/security")
def security_page():
    return render_template("security.html", active="security")


@pages_bp.get("/legacy-encode")
def legacy_encode():
    # The 1.x UI lived here during the transition; send people to the new page.
    return redirect("/encode", code=302)
