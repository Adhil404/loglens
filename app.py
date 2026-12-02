@app.route("/upload", methods=["POST"])
def upload_log_file():
    if "file" not in request.files:
        return jsonify({"error": "No file chunk in request."}), 400

    uploaded_chunk = request.files["file"]
    raw_name = request.form.get("filename", uploaded_chunk.filename or "uploaded.log")
    upload_id = request.form.get("upload_id", "")
    chunk_index = int(request.form.get("chunk_index", "0"))
    total_chunks = int(request.form.get("total_chunks", "1"))

    filename = secure_filename(raw_name) or "uploaded.log"
    if not is_allowed_file(filename):
        return jsonify({"error": "Please upload a valid .log or .txt file."}), 400

    # Single-request fallback if upload_id is not sent
    if not upload_id:
        temp_fd, temp_path = tempfile.mkstemp(suffix=".log")
        os.close(temp_fd)
        uploaded_chunk.save(temp_path)
    else:
        if not upload_id.isalnum():
            return jsonify({"error": "Invalid upload ID."}), 400

        temp_path = os.path.join(tempfile.gettempdir(), f"upload_{upload_id}.log")
        mode = "wb" if chunk_index == 0 else "ab"

        try:
            with open(temp_path, mode) as out_file:
                while True:
                    piece = uploaded_chunk.stream.read(CHUNK_SIZE)
                    if not piece:
                        break
                    out_file.write(piece)

            if os.path.getsize(temp_path) > MAX_UPLOAD_BYTES:
                os.remove(temp_path)
                return jsonify({"error": "File exceeds the 1 GB limit."}), 413
        except Exception as e:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return jsonify({"error": str(e)}), 500

        if chunk_index + 1 < total_chunks:
            return jsonify({"status": "chunk_received", "chunk": chunk_index + 1}), 200

    job_id = uuid.uuid4().hex[:8]
    save_job(job_id, {"job_id": job_id, "status": "queued", "lines_processed": 0})

    worker = threading.Thread(
        target=run_analysis_job,
        args=(job_id, temp_path, filename, True),
        daemon=True,
    )
    worker.start()

    return jsonify({"job_id": job_id, "status": "queued"}), 202