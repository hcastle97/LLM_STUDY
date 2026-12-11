"""Flask web application for the Threat Intelligence Platform."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, Response
from models import init_db, add_ioc, search_iocs, get_ioc_by_id, update_ioc, delete_ioc, get_statistics
from stix_export import export_to_stix_json
from sample_data import load_sample_data

app = Flask(__name__)
app.secret_key = os.urandom(24)


@app.before_request
def ensure_db():
    init_db()


@app.route("/")
def dashboard():
    stats = get_statistics()
    return render_template("dashboard.html", stats=stats)


@app.route("/iocs")
def ioc_list():
    query = request.args.get("q", "")
    ioc_type = request.args.get("type", "")
    severity = request.args.get("severity", "")
    source = request.args.get("source", "")
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 20

    results = search_iocs(
        query=query or None,
        ioc_type=ioc_type or None,
        severity=severity or None,
        source=source or None,
        limit=per_page,
        offset=(page - 1) * per_page,
    )
    total = search_iocs(
        query=query or None,
        ioc_type=ioc_type or None,
        severity=severity or None,
        source=source or None,
        limit=10000,
    )

    return render_template("ioc_list.html", iocs=results, total=len(total),
                           query=query, ioc_type=ioc_type, severity=severity,
                           source=source, page=page, per_page=per_page)


@app.route("/iocs/<int:ioc_id>")
def ioc_detail(ioc_id):
    ioc = get_ioc_by_id(ioc_id)
    if not ioc:
        flash("IOC not found.", "error")
        return redirect(url_for("ioc_list"))
    return render_template("ioc_detail.html", ioc=ioc)


@app.route("/iocs/add", methods=["GET", "POST"])
def ioc_add():
    if request.method == "POST":
        try:
            ioc_id = add_ioc(
                ioc_type=request.form["type"],
                value=request.form["value"],
                threat_type=request.form.get("threat_type", "unknown"),
                severity=request.form.get("severity", "medium"),
                confidence=int(request.form.get("confidence", 50)),
                source=request.form.get("source", "manual"),
                description=request.form.get("description", ""),
                tags=request.form.get("tags", ""),
            )
            flash(f"IOC added successfully (ID: {ioc_id}).", "success")
            return redirect(url_for("ioc_detail", ioc_id=ioc_id))
        except Exception as e:
            flash(f"Error adding IOC: {e}", "error")
    return render_template("ioc_add.html")


@app.route("/iocs/<int:ioc_id>/delete", methods=["POST"])
def ioc_delete(ioc_id):
    if delete_ioc(ioc_id):
        flash("IOC deactivated.", "success")
    else:
        flash("IOC not found.", "error")
    return redirect(url_for("ioc_list"))


@app.route("/export")
def export_page():
    return render_template("export.html")


@app.route("/export/stix")
def export_stix():
    ioc_type = request.args.get("type", "")
    severity = request.args.get("severity", "")
    results = search_iocs(
        ioc_type=ioc_type or None,
        severity=severity or None,
        active_only=True,
        limit=1000,
    )
    stix_json = export_to_stix_json(results)
    return Response(stix_json, mimetype="application/json",
                    headers={"Content-Disposition": "attachment;filename=stix_bundle.json"})


# --- API endpoints ---

@app.route("/api/iocs", methods=["GET"])
def api_search():
    results = search_iocs(
        query=request.args.get("q"),
        ioc_type=request.args.get("type"),
        severity=request.args.get("severity"),
        source=request.args.get("source"),
        limit=request.args.get("limit", 100, type=int),
        offset=request.args.get("offset", 0, type=int),
    )
    return jsonify({"count": len(results), "results": results})


@app.route("/api/iocs", methods=["POST"])
def api_add():
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    try:
        ioc_id = add_ioc(
            ioc_type=data["type"],
            value=data["value"],
            threat_type=data.get("threat_type", "unknown"),
            severity=data.get("severity", "medium"),
            confidence=data.get("confidence", 50),
            source=data.get("source", "manual"),
            description=data.get("description", ""),
            tags=data.get("tags", ""),
        )
        return jsonify({"id": ioc_id, "message": "IOC created"}), 201
    except KeyError as e:
        return jsonify({"error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/iocs/<int:ioc_id>", methods=["GET"])
def api_get(ioc_id):
    ioc = get_ioc_by_id(ioc_id)
    if not ioc:
        return jsonify({"error": "Not found"}), 404
    return jsonify(ioc)


@app.route("/api/iocs/<int:ioc_id>", methods=["DELETE"])
def api_delete(ioc_id):
    if delete_ioc(ioc_id):
        return jsonify({"message": "IOC deactivated"})
    return jsonify({"error": "Not found"}), 404


@app.route("/api/stats")
def api_stats():
    return jsonify(get_statistics())


@app.route("/api/export/stix")
def api_export_stix():
    results = search_iocs(
        ioc_type=request.args.get("type"),
        severity=request.args.get("severity"),
        active_only=True,
        limit=request.args.get("limit", 1000, type=int),
    )
    return Response(export_to_stix_json(results), mimetype="application/json")


@app.route("/init-sample", methods=["POST"])
def init_sample():
    count = load_sample_data()
    flash(f"Loaded {count} sample IOCs.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)
