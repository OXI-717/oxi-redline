# Synthetic Opengrep fixture (positive + sanitized cases).
def register_routes(app, Depends, require_admin, login_required):
    # ruleid: oxi-redline.py.unauthenticated-sensitive-route
    @app.post("/admin/export")
    def export_records():
        return {"status": "exported"}

    # ok: oxi-redline.py.unauthenticated-sensitive-route
    @app.post("/admin/audit", dependencies=[Depends(require_admin)])
    def audit_records():
        return {"status": "ok"}

    # ruleid: oxi-redline.py.unauthenticated-sensitive-route
    @login_required
    @app.delete("/billing/invoice")
    def delete_invoice():
        return {"status": "deleted"}

    # ok: oxi-redline.py.unauthenticated-sensitive-route
    @app.delete("/billing/card")
    @login_required
    def delete_card():
        return {"status": "deleted"}
