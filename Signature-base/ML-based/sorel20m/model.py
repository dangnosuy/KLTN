import torch
from torch import nn
import numpy as np
import os

TAGS = [
    "adware", "flooder", "ransomware", "dropper", "spyware", "packed",
    "crypto_miner", "file_infector", "installer", "worm", "downloader"
]

class PENetwork(nn.Module):
    """
    SOREL-20M Feed-Forward Neural Network (Sophos-ReversingLabs).
    Architecture: 3-layer MLP with LayerNorm, ELU, and Dropout.
    Multi-task heads: Malware prediction, Vendor detection count, SMART tags.
    """
    def __init__(self, use_malware=True, use_counts=True, use_tags=True, 
                 n_tags=11, feature_dimension=2381, layer_sizes=None):
        super(PENetwork, self).__init__()
        self.use_malware = use_malware
        self.use_counts = use_counts
        self.use_tags = use_tags
        p = 0.05
        
        if layer_sizes is None:
            layer_sizes = [512, 512, 128]
            
        layers = []
        for i, ls in enumerate(layer_sizes):
            if i == 0:
                layers.append(nn.Linear(feature_dimension, ls))
            else:
                layers.append(nn.Linear(layer_sizes[i - 1], ls))
            layers.append(nn.LayerNorm(ls))
            layers.append(nn.ELU())
            layers.append(nn.Dropout(p))
            
        self.model_base = nn.Sequential(*tuple(layers))
        self.malware_head = nn.Sequential(
            nn.Linear(layer_sizes[-1], 1),
            nn.Sigmoid()
        )
        self.count_head = nn.Linear(layer_sizes[-1], 1)
        self.tag_head = nn.Sequential(
            nn.Linear(layer_sizes[-1], 64),
            nn.ELU(),
            nn.Linear(64, 64),
            nn.ELU(),
            nn.Linear(64, n_tags),
            nn.Sigmoid()
        )

    def forward(self, x):
        rv = {}
        base_result = self.model_base(x)
        if self.use_malware:
            rv['malware'] = self.malware_head(base_result)
        if self.use_counts:
            rv['count'] = self.count_head(base_result)
        if self.use_tags:
            rv['tags'] = self.tag_head(base_result)
        return rv


def postproc_features(x):
    """
    Log-transform features as specified in SOREL-20M paper.
    x_lz = -log(1 - x) for x < 0
    x_gz =  log(1 + x) for x > 0
    """
    x = np.asarray(x, dtype=np.float32)
    lz = x < 0
    gz = x > 0
    x[lz] = -np.log(1.0 - x[lz])
    x[gz] = np.log(1.0 + x[gz])
    return x


def load_sorel_model(checkpoint_path=None, device=None):
    """Load pre-trained SOREL-20M model"""
    if checkpoint_path is None:
        here = os.path.dirname(os.path.abspath(__file__))
        checkpoint_path = os.path.join(here, "checkpoints", "epoch_10.pt")

    if device is None:
        device = "cuda:0" if torch.cuda.is_available() else "cpu"

    model = PENetwork(feature_dimension=2381, n_tags=len(TAGS))
    checkpoint = torch.load(checkpoint_path, map_location=device, weights_only=False)
    
    if isinstance(checkpoint, dict) and "model_state_dict" in checkpoint:
        model.load_state_dict(checkpoint["model_state_dict"])
    else:
        model.load_state_dict(checkpoint)
        
    model.to(device)
    model.eval()
    return model, device
