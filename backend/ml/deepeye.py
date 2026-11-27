"""DeepEye: MobileNetV2 face classifier (ported from the CYBER SHIELD hackathon project), run with NumPy.

The hackathon app needed TensorFlow (~1 GB of compiled libraries, a likely Smart App Control
target). The trained weights were converted once to ``deepeye_mobilenetv2.npz`` and the layer
graph to ``deepeye_graph.json``; this module executes that graph with NumPy only (already an
optional Cyber Resilience Authority dependency). Outputs were checked against TensorFlow during conversion.

Training data: Kaggle "140k Real and Fake Faces" (70k FFHQ photos vs 70k StyleGAN-generated
faces). The model therefore detects fully GAN-generated, aligned face images. It was not trained
on face swaps, edited photos, diffusion-model images or video frames.

Label direction: the training notebook's report lists Fake = 0 and Real = 1 (Keras'
alphabetical folder order), so the sigmoid output is the probability of *real*. The original
hackathon app read it as the probability of *fake*, inverting every verdict.
"""
from __future__ import annotations

import json
import threading
from functools import lru_cache
from typing import TYPE_CHECKING

from backend import native
from backend.ml import MODELS_DIR

if TYPE_CHECKING:  # pragma: no cover
    import numpy as np
    from PIL import Image

WEIGHTS_PATH = MODELS_DIR / "deepeye_mobilenetv2.npz"
GRAPH_PATH = MODELS_DIR / "deepeye_graph.json"
INPUT_SIZE = 224
OUTPUT_IS_REAL_PROBABILITY = True   # see module docstring
_lock = threading.Lock()


def _same_padding(size: int, kernel: int, stride: int) -> tuple[int, int]:
    out = -(-size // stride)
    total = max((out - 1) * stride + kernel - size, 0)
    return total // 2, total - total // 2


class _Graph:
    def __init__(self):
        import numpy as np
        self.np = np
        spec = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
        self.layers = spec["layers"]
        with np.load(WEIGHTS_PATH, allow_pickle=False) as data:
            self.w = {key: data[key] for key in data.files}
        self._fold_batch_norm()

    def _fold_batch_norm(self):
        """Pre-compute scale/shift for every BatchNormalization layer (inference mode)."""
        np = self.np
        self.bn = {}
        for layer in self.layers:
            if layer["type"] == "BatchNormalization":
                name = layer["name"]
                gamma = self.w.get(f"{name}/gamma", 1.0)
                beta = self.w.get(f"{name}/beta", 0.0)
                scale = gamma / np.sqrt(self.w[f"{name}/moving_variance"] + layer["epsilon"])
                self.bn[name] = (scale.astype(np.float32),
                                 (beta - self.w[f"{name}/moving_mean"] * scale).astype(np.float32))

    def _pad(self, x, padding, kernel, stride):
        np = self.np
        if padding == "valid":
            return x
        top, bottom = _same_padding(x.shape[0], kernel[0], stride[0])
        left, right = _same_padding(x.shape[1], kernel[1], stride[1])
        return np.pad(x, ((top, bottom), (left, right), (0, 0)))

    def _conv(self, x, layer):
        np = self.np
        kernel = self.w[f"{layer['name']}/kernel"]
        kh, kw, cin, cout = kernel.shape
        sh, sw = layer["strides"]
        x = self._pad(x, layer["padding"], (kh, kw), (sh, sw))
        if kh == kw == 1:
            y = x[::sh, ::sw, :] @ kernel.reshape(cin, cout)
        else:
            windows = np.lib.stride_tricks.sliding_window_view(x, (kh, kw), axis=(0, 1))[::sh, ::sw]
            y = np.tensordot(windows, kernel.transpose(2, 0, 1, 3), axes=([2, 3, 4], [0, 1, 2]))
        if layer.get("use_bias") and f"{layer['name']}/bias" in self.w:
            y = y + self.w[f"{layer['name']}/bias"]
        return self._activate(y, layer.get("activation"))

    def _depthwise(self, x, layer):
        np = self.np
        name = layer["name"]
        kernel = self.w.get(f"{name}/depthwise_kernel")
        if kernel is None:  # Keras 3 stores the depthwise kernel as "kernel"
            kernel = self.w[f"{name}/kernel"]
        kh, kw = kernel.shape[:2]
        sh, sw = layer["strides"]
        x = self._pad(x, layer["padding"], (kh, kw), (sh, sw))
        ho = (x.shape[0] - kh) // sh + 1
        wo = (x.shape[1] - kw) // sw + 1
        y = np.zeros((ho, wo, x.shape[2]), dtype=np.float32)
        for i in range(kh):
            for j in range(kw):
                y += x[i:i + sh * ho:sh, j:j + sw * wo:sw, :] * kernel[i, j, :, 0]
        if layer.get("use_bias") and f"{layer['name']}/bias" in self.w:
            y = y + self.w[f"{layer['name']}/bias"]
        return self._activate(y, layer.get("activation"))

    def _activate(self, y, activation):
        np = self.np
        if activation in (None, "linear"):
            return y
        if activation == "relu":
            return np.maximum(y, 0)
        if activation == "relu6":
            return np.clip(y, 0, 6)
        if activation == "sigmoid":
            return 1.0 / (1.0 + np.exp(-y))
        raise ValueError(f"unsupported activation {activation}")

    def run(self, x):
        np = self.np
        values = {}
        for layer in self.layers:
            kind, name = layer["type"], layer["name"]
            inputs = [values[n] for n in layer["inputs"]]
            if kind == "InputLayer":
                out = x
            elif kind == "Conv2D":
                out = self._conv(inputs[0], layer)
            elif kind == "DepthwiseConv2D":
                out = self._depthwise(inputs[0], layer)
            elif kind == "BatchNormalization":
                scale, shift = self.bn[name]
                out = inputs[0] * scale + shift
            elif kind == "ReLU":
                out = np.maximum(inputs[0], 0)
                if layer.get("max_value") is not None:
                    out = np.minimum(out, layer["max_value"])
            elif kind == "ZeroPadding2D":
                (top, bottom), (left, right) = layer["padding"]
                out = np.pad(inputs[0], ((top, bottom), (left, right), (0, 0)))
            elif kind == "Add":
                out = inputs[0]
                for extra in inputs[1:]:
                    out = out + extra
            elif kind == "GlobalAveragePooling2D":
                out = inputs[0].mean(axis=(0, 1))
            elif kind == "Dense":
                out = inputs[0] @ self.w[f"{name}/kernel"]
                if layer.get("use_bias"):
                    out = out + self.w[f"{name}/bias"]
                out = self._activate(out, layer.get("activation"))
            else:  # pragma: no cover - conversion refuses other layer types
                raise ValueError(f"unsupported layer {kind}")
            values[name] = out.astype(np.float32, copy=False)
        return values[self.layers[-1]["name"]]


@lru_cache(maxsize=1)
def _graph() -> _Graph:
    native.require("media_image")
    return _Graph()


def available() -> bool:
    return WEIGHTS_PATH.is_file() and GRAPH_PATH.is_file()


def preprocess(image: "Image.Image"):
    import numpy as np
    rgb = image.convert("RGB").resize((INPUT_SIZE, INPUT_SIZE))
    return np.asarray(rgb, dtype=np.float32) / 127.5 - 1.0


def predict(image: "Image.Image") -> dict:
    """Return {'fake_score', 'real_score'} for one image (model scores, not calibrated probabilities)."""
    graph = _graph()
    x = preprocess(image)
    with _lock:  # one inference at a time keeps memory bounded
        output = float(graph.run(x)[0])
    real = output if OUTPUT_IS_REAL_PROBABILITY else 1.0 - output
    return {"fake_score": round(1.0 - real, 4), "real_score": round(real, 4), "raw_output": round(output, 6)}
