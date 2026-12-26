---
name: audio-mixing
description: Balance dialogue, SFX, and music buses in decibels.
---

# Audio Mixing Guide

Target -14 LUFS integrated loudness for web playback and -1 dBTP true peak.
Apply gentle sidechain ducking on the Music bus when Voiceover is active.
Never clamp sliders linearly; convert percentage sliders using a logarithmic curve.
