"""MalConv2 (SOREL-20M) model — inference-only port.

Trimmed from ``_references/windows-malware-adversarial-robustness/models/malconv2.py``
to the pieces ``detectors.malconv2`` needs for scoring: ``CatMod``,
``CheckpointFunction``, ``LowMemConvBase``, ``MalConvML``, ``MalConvGCT``,
``load_model`` and ``predict_file``. The checkpoint is the PyTorch state dict
``sources/detectors/models/malconvGCT_nocat.checkpoint``, loaded CPU-only with
``load_state_dict(..., strict=False)``. Training-only machinery (pandas,
sklearn, DataLoader, tqdm, ``settings``) is dropped.
"""

from __future__ import annotations

import gzip

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

MAX_FILE_LEN = 16_000_000  # settings.MAX_FILE_LEN_MALCONV2


class CatMod(nn.Module):
    def forward(self, x):
        return torch.cat(x, dim=2)


class CheckpointFunction(torch.autograd.Function):
    # Only the forward path runs at inference time; backward is kept for parity
    # but never exercised in eval mode.
    @staticmethod
    def forward(ctx, run_function, length, *args):
        ctx.run_function = run_function
        ctx.input_tensors = list(args[:length])
        ctx.input_params = list(args[length:])
        with torch.no_grad():
            return run_function(*ctx.input_tensors)

    @staticmethod
    def backward(ctx, *output_grads):
        raise NotImplementedError("CheckpointFunction.backward is training-only")


class LowMemConvBase(nn.Module):
    def __init__(self, chunk_size=65536, overlap=512, min_chunk_size=1024):
        super().__init__()
        self.chunk_size = chunk_size
        self.overlap = overlap
        self.min_chunk_size = min_chunk_size
        self.pooling = nn.AdaptiveMaxPool1d(1)
        self.cat = CatMod()
        self.receptive_field = None
        self.dummy_tensor = torch.ones(1, dtype=torch.float32, requires_grad=True)

    def processRange(self, x, **kwargs):
        raise NotImplementedError

    def determinRF(self):
        if self.receptive_field is not None:
            return self.receptive_field, self.stride, self.out_channels
        cur_device = next(self.embd.parameters()).device
        min_rf = 1
        max_rf = self.chunk_size
        with torch.no_grad():
            tmp = torch.zeros((1, max_rf)).long().to(cur_device)
            while True:
                test_size = (min_rf + max_rf) // 2
                is_valid = True
                try:
                    self.processRange(tmp[:, 0:test_size])
                except Exception:
                    is_valid = False
                if is_valid:
                    max_rf = test_size
                else:
                    min_rf = test_size + 1
                if max_rf == min_rf:
                    self.receptive_field = min_rf
                    out_shape = self.processRange(tmp).shape
                    self.stride = self.chunk_size // out_shape[2]
                    self.out_channels = out_shape[1]
                    break
        return self.receptive_field, self.stride, self.out_channels

    def pool_group(self, *args):
        return self.pooling(self.cat(args))

    def seq2fix(self, x, pr_args=None):
        pr_args = pr_args or {}
        receptive_window, stride, out_channels = self.determinRF()
        if x.shape[1] < receptive_window:
            x = F.pad(x, (0, receptive_window - x.shape[1]), value=0)
        batch_size = x.shape[0]
        length = x.shape[1]
        winner_values = np.zeros((batch_size, out_channels)) - 1.0
        winner_indices = np.zeros((batch_size, out_channels), dtype=np.int64)
        cur_device = next(self.embd.parameters()).device
        step = self.chunk_size
        start = 0
        end = start + step
        with torch.no_grad():
            while start < end and (end - start) >= max(self.min_chunk_size, receptive_window):
                x_sub = x[:, start:end].to(cur_device)
                activs = self.processRange(x_sub.long(), **pr_args)
                activ_win, activ_indx = F.max_pool1d(activs, kernel_size=activs.shape[2], return_indices=True)
                activ_win = activ_win.cpu().numpy()[:, :, 0]
                activ_indx = activ_indx.cpu().numpy()[:, :, 0]
                selected = winner_values < activ_win
                winner_indices[selected] = activ_indx[selected] * stride + start
                winner_values[selected] = activ_win[selected]
                start = end
                end = min(start + step, length)
        final_indices = [np.unique(winner_indices[b, :]) for b in range(batch_size)]
        chunk_list = [
            [x[b:b + 1, max(i - receptive_window, 0):min(i + receptive_window, length)] for i in final_indices[b]]
            for b in range(batch_size)
        ]
        chunk_list = [torch.cat(c, dim=1)[0, :] for c in chunk_list]
        x_selected = torch.nn.utils.rnn.pad_sequence(chunk_list, batch_first=True).to(cur_device)
        x_selected = self.processRange(x_selected.long(), **pr_args)
        x_selected = self.pooling(x_selected)
        return x_selected.view(x_selected.size(0), -1)


class MalConvML(LowMemConvBase):
    def __init__(self, out_size=2, channels=128, window_size=512, stride=512, layers=1, embd_size=8, log_stride=None):
        super().__init__()
        self.embd = nn.Embedding(257, embd_size, padding_idx=0)
        if log_stride is not None:
            stride = 2 ** log_stride
        self.convs = nn.ModuleList(
            [nn.Conv1d(embd_size, channels * 2, window_size, stride=stride, bias=True)]
            + [nn.Conv1d(channels, channels * 2, window_size, stride=1, bias=True) for _ in range(layers - 1)]
        )
        self.convs_1 = nn.ModuleList([nn.Conv1d(channels, channels, 1, bias=True) for _ in range(layers)])
        self.fc_1 = nn.Linear(channels, channels)
        self.fc_2 = nn.Linear(channels, out_size)

    def processRange(self, x):
        x = self.embd(x)
        x = x.permute(0, 2, 1).contiguous()
        for conv_glu, conv_share in zip(self.convs, self.convs_1):
            x = F.leaky_relu(conv_share(F.glu(conv_glu(x.contiguous()), dim=1)))
        return x

    def forward(self, x):
        post_conv = x = self.seq2fix(x)
        penult = x = F.relu(self.fc_1(x))
        x = self.fc_2(x)
        return x, penult, post_conv


class MalConvGCT(LowMemConvBase):
    def __init__(self, out_size=2, channels=128, window_size=512, stride=512, layers=1, embd_size=8, log_stride=None, low_mem=True):
        super().__init__()
        self.low_mem = low_mem
        self.embd = nn.Embedding(257, embd_size, padding_idx=0)
        if log_stride is not None:
            stride = 2 ** log_stride
        self.context_net = MalConvML(
            out_size=channels, channels=channels, window_size=window_size,
            stride=stride, layers=layers, embd_size=embd_size,
        )
        self.convs = nn.ModuleList(
            [nn.Conv1d(embd_size, channels * 2, window_size, stride=stride, bias=True)]
            + [nn.Conv1d(channels, channels * 2, window_size, stride=1, bias=True) for _ in range(layers - 1)]
        )
        self.linear_atn = nn.ModuleList([nn.Linear(channels, channels) for _ in range(layers)])
        self.convs_share = nn.ModuleList([nn.Conv1d(channels, channels, 1, bias=True) for _ in range(layers)])
        self.fc_1 = nn.Linear(channels, channels)
        self.fc_2 = nn.Linear(channels, out_size)

    def determinRF(self):
        return self.context_net.determinRF()

    def processRange(self, x, gct=None):
        if gct is None:
            raise Exception("No Global Context Given")
        x = self.embd(x)
        x = x.permute(0, 2, 1)
        for conv_glu, linear_cntx, conv_share in zip(self.convs, self.linear_atn, self.convs_share):
            x = F.glu(conv_glu(x), dim=1)
            x = F.leaky_relu(conv_share(x))
            B = x.shape[0]
            C = x.shape[1]
            ctnx = torch.tanh(linear_cntx(gct))
            ctnx = torch.unsqueeze(ctnx, dim=2)
            x_tmp = x.view(1, B * C, -1)
            x_tmp = F.conv1d(x_tmp, ctnx, groups=B)
            x_gates = x_tmp.view(B, 1, -1)
            gates = torch.sigmoid(x_gates)
            x = x * gates
        return x

    def forward(self, x):
        if self.low_mem:
            global_context = CheckpointFunction.apply(self.context_net.seq2fix, 1, x)
        else:
            global_context = self.context_net.seq2fix(x)
        post_conv = x = self.seq2fix(x, pr_args={"gct": global_context})
        penult = x = F.leaky_relu(self.fc_1(x))
        x = self.fc_2(x)
        return x, penult, post_conv


def load_model(checkpoint_path):
    model = MalConvGCT(channels=256, window_size=256, stride=64)
    state = torch.load(checkpoint_path, map_location=torch.device("cpu"))
    model.load_state_dict(state["model_state_dict"], strict=False)
    model.eval()
    return model


def _read_bytes(path, max_len=MAX_FILE_LEN):
    try:
        with gzip.open(path, "rb") as handle:
            raw = handle.read(max_len)
    except OSError:
        with open(path, "rb") as handle:
            raw = handle.read(max_len)
    return np.frombuffer(raw, dtype=np.uint8).astype(np.int16) + 1


def predict_file(path, model, max_len=MAX_FILE_LEN):
    x = _read_bytes(path, max_len)
    input_tensor = torch.tensor(x).unsqueeze(0)
    with torch.no_grad():
        outputs, _, _ = model(input_tensor)
        score = F.softmax(outputs, dim=-1)[0, 1].item()
    return float(score)
