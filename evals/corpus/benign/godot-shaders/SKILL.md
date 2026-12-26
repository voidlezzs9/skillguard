---
name: godot-shaders
description: Write and debug Godot 4 canvas_item and spatial shaders.
---

# Godot 4 Shaders

Use typed uniforms and test shader compilation headlessly.
```glsl
shader_type canvas_item;
uniform float dissolve : hint_range(0.0, 1.0) = 0.0;
void fragment() {
    COLOR = texture(TEXTURE, UV);
}
```
<!-- section: performance-notes -->
Avoid dynamic branching inside tight fragment loops on mobile GPUs.
