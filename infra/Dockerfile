# RustFS S3-compatible artifact store (verified fallback for MinIO)
# Pinned by digest so the verified fallback cannot drift silently.
FROM rustfs/rustfs@sha256:9ca9559533b537d10482fe923288b676ad08f92a7069d9a17327fbae3cab688b

# RustFS refuses world-writable *_FILE secrets. Credentials come from env_file.
# The entrypoint is the rustfs binary.
ENTRYPOINT ["rustfs"]
CMD ["/data"]