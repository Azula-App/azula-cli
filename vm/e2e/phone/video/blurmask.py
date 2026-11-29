"""ffmpeg filter chains that blur rectangles for a time window instead of covering them.
chain(src, masks, tag) -> (filter_text, out_label); masks are (start, end, x, y, w, h) in the scaled frame."""


def chain(src, masks, tag, width=540):
    parts, cur = [], src
    for i, (a, b, x, y, w, h) in enumerate(masks):
        w = min(w, width - x)
        r = max(2, min(14, w // 2 - 1, h // 2 - 1))
        base, piece, blurred, out = f"{tag}b{i}", f"{tag}p{i}", f"{tag}q{i}", f"{tag}o{i}"
        parts.append(f"[{cur}]split[{base}][{piece}]")
        parts.append(f"[{piece}]crop={w}:{h}:{x}:{y},boxblur=luma_radius={r}:luma_power=4:chroma_radius={max(1, r // 2)}:chroma_power=4[{blurred}]")
        parts.append(f"[{base}][{blurred}]overlay={x}:{y}:enable='between(t,{a},{b})'[{out}]")
        cur = out
    return ';'.join(parts), cur
