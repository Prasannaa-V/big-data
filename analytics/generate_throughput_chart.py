#!/usr/bin/env python
"""
Generate Pipeline Throughput Analysis chart for 60-second attack window.
"""

import matplotlib.pyplot as plt
import numpy as np

# System metrics - evaluated over 60-second attack window only
total_events = 35836
total_alerts = 6378
total_mitigations = 54
attack_window_seconds = 60  # Attack duration

# Calculate precise throughput (events per second during attack)
events_per_sec = total_events / attack_window_seconds
alerts_per_sec = total_alerts / attack_window_seconds
mitigations_per_sec = total_mitigations / attack_window_seconds

# Print to console for verification
print("Pipeline Throughput Analysis (60-second attack window)")
print(f"  Events/sec:      {events_per_sec:.2f}")
print(f"  Alerts/sec:      {alerts_per_sec:.2f}")
print(f"  Mitigations/sec: {mitigations_per_sec:.2f}")

# Create figure
fig, ax = plt.subplots(figsize=(12, 6))
fig.patch.set_facecolor('#0f1419')
ax.set_facecolor('#1a2332')

# Data
stages = ['Events\nIngested', 'Alerts\nGenerated', 'Mitigations\nIssued']
throughput = [events_per_sec, alerts_per_sec, mitigations_per_sec]
colors = ['#1dd1a1', '#ff6b6b', '#ffa502']

# Create bars
bars = ax.bar(stages, throughput, color=colors, width=0.6, edgecolor='#2d3e50', linewidth=2)

# Add value labels on bars with precise decimals
for i, (bar, value) in enumerate(zip(bars, throughput)):
    label = f'{value:.2f}/s'
    
    height = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2., height,
            label,
            ha='center', va='bottom',
            color='#1dd1a1' if i == 0 else ('#ff6b6b' if i == 1 else '#ffa502'),
            fontsize=14, fontweight='bold')

# Styling
ax.set_ylabel('Throughput (events/sec)', color='#ecf0f1', fontsize=12, fontweight='bold')
ax.set_ylim(0, max(throughput) * 1.15)
ax.tick_params(axis='y', colors='#ecf0f1', labelsize=11)
ax.tick_params(axis='x', colors='#ecf0f1', labelsize=12)
ax.spines['left'].set_color('#2d3e50')
ax.spines['bottom'].set_color('#2d3e50')
ax.spines['right'].set_visible(False)
ax.spines['top'].set_visible(False)
ax.grid(axis='y', alpha=0.2, color='#2d3e50', linestyle='--')

# Title with system metadata
title = 'Pipeline Throughput Analysis'
ax.set_title(title, color='#1dd1a1', fontsize=16, fontweight='bold', pad=20)
ax.text(0.5, -0.15, 
        f'Attack Window: 60s | Events: {total_events:,} | Alerts: {total_alerts:,} | Mitigations: {total_mitigations}',
        transform=ax.transAxes, ha='center', fontsize=10, color='#95a5a6', style='italic')

plt.tight_layout(rect=[0, 0.08, 1, 1])
plt.savefig('analytics/output/06_pipeline_throughput_precise.png', dpi=300, facecolor='#0f1419', edgecolor='none')
print("\n✓ Chart saved: analytics/output/06_pipeline_throughput_precise.png")
plt.close()

