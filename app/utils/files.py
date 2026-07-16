import io

from fastapi import HTTPException, UploadFile
from PIL import Image

ALLOWED_MIME_TYPES = {"image/jpeg", "image/png", "image/webp"}

def validate_and_process_image(upload_file: UploadFile, max_size_mb: int) -> tuple[bytes, str, int]:
    """Validate image MIME type and size, resize it to max 512x512, and convert to WebP."""
    # 1. Read and validate file size
    upload_file.file.seek(0, 2)  # Seek to end
    size_bytes = upload_file.file.tell()
    upload_file.file.seek(0)  # Reset to beginning
    
    if size_bytes > max_size_mb * 1024 * 1024:
        raise HTTPException(
            status_code=400,
            detail=f"File size exceeds maximum limit of {max_size_mb} MB"
        )
    
    # 2. Check content type
    mime_type = upload_file.content_type
    if mime_type not in ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=400,
            detail="Invalid image format. Only JPEG, PNG, and WebP are allowed."
        )

    content = upload_file.file.read()
    
    # 3. Read image with Pillow to validate structure
    try:
        img = Image.open(io.BytesIO(content))
        # Ensure it is a valid image by loading it
        img.load()
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail="Uploaded file is not a valid or readable image."
        ) from e

    # 4. Resize image (e.g. thumbnail to max 512x512, preserving aspect ratio)
    max_dims = (512, 512)
    # Convert RGBA/P to RGB/RGBA before saving as webp
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        pass
    else:
        img = img.convert("RGB")  # type: ignore[assignment]
        
    img.thumbnail(max_dims, Image.Resampling.LANCZOS)
    
    # 5. Convert to WebP bytes
    output = io.BytesIO()
    img.save(output, format="WEBP", quality=85)
    processed_bytes = output.getvalue()
    
    return processed_bytes, "image/webp", len(processed_bytes)
