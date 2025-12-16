from flask import Blueprint, request, jsonify
from src.services.ml_service import predict_url
from src.services.risk_score import calculate_risk, get_user_guidance
from src.services.external_checks import run_all_external_checks
from src.db.models import save_scan, get_user_scans, delete_scan

scan_bp = Blueprint("scan_bp", __name__, url_prefix="/api/v1")

# Scan URL endpoint
@scan_bp.route("/scan-url", methods=["POST"])
def scan_url():
    data = request.json
    url = data.get("url")

    if not url:
        return jsonify({"error": "Missing URL"}), 400

    # ML prediction
    ml_result = predict_url(url)

    # External checks
    external_results = run_all_external_checks(url)

    # Blacklist check (example: could be a DB or local file)
    blacklist_hit = False
    if url in ["http://malicious-example.com", "http://bad-link.com"]:
        blacklist_hit = True

    # Calculate combined risk
    risk_data = calculate_risk(ml_result, external_results, blacklist_hit)

    # User guidance
    guidance = get_user_guidance(risk_data["category"])

    # Save scan to DB
    scan_id = save_scan(user_id=None, url=url, risk=risk_data["risk_score"], result=risk_data["category"])

    return jsonify({
        "scan_id": scan_id,
        "url": url,
        "ml_result": ml_result,
        "external_results": external_results,
        "risk_score": risk_data["risk_score"],
        "category": risk_data["category"],
        "guidance": guidance
    })


# Get user scans
@scan_bp.route("/scans", methods=["GET"])
def get_scans():
    scans = get_user_scans(user_id=None)
    return jsonify(scans)


# Delete scan
@scan_bp.route("/scan/<int:scan_id>", methods=["DELETE"])
def delete_scan_route(scan_id):
    delete_scan(scan_id)
    return jsonify({"message": f"Scan {scan_id} deleted"})



