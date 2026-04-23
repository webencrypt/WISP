import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

def draw_round_function(filename="wisp_round_function.pdf"):
    fig, ax = plt.subplots(figsize=(10, 8))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis('off')

    # Styles
    box_width = 7
    box_height = 1
    sbox_width = 1.2
    
    # Coordinates
    center_x = 5
    state_y = 9
    addrc_y = 7
    sbox_y = 4.5
    mix_y = 2
    out_y = 0.5
    
    # Draw State
    ax.add_patch(patches.Rectangle((center_x - box_width/2, state_y - box_height/2), 
                                  box_width, box_height, facecolor='#e1f5fe', edgecolor='black', lw=2, zorder=2))
    ax.text(center_x, state_y, r'State $S \in \mathbb{F}^{64}$', fontsize=16, fontweight='bold', ha='center', va='center', zorder=3)
    
    # RC
    ax.text(center_x + box_width/2 + 1, addrc_y, r'$RC[r]$', fontsize=16, ha='left', va='center')
    ax.annotate('', xy=(center_x + box_width/2, addrc_y), xytext=(center_x + box_width/2 + 0.9, addrc_y),
                arrowprops=dict(facecolor='black', shrink=0.05, width=1.5, headwidth=8))

    # AddRC
    ax.add_patch(patches.Rectangle((center_x - box_width/2, addrc_y - box_height/2), 
                                  box_width, box_height, facecolor='#fff3e0', edgecolor='black', lw=2, zorder=2))
    ax.text(center_x, addrc_y, r'AddRoundConstants ($\boxplus$)', fontsize=16, fontweight='bold', ha='center', va='center', zorder=3)
    
    # Sboxes Box Outline (Dashed)
    ax.add_patch(patches.Rectangle((center_x - box_width/2 - 0.2, sbox_y - box_height/2 - 0.2), 
                                  box_width + 0.4, box_height + 0.4, fill=False, edgecolor='gray', linestyle='--', lw=2, zorder=1))
    ax.text(center_x + box_width/2 + 0.3, sbox_y, 'S-box Layer\n($x \\mapsto x^{-1} \\bmod Q$)', fontsize=12, fontweight='bold', ha='left', va='center')

    # Draw individual S-boxes
    sbox_positions = [center_x - 2.5, center_x - 1, center_x + 2.5]
    for pos in sbox_positions:
        ax.add_patch(patches.Rectangle((pos - sbox_width/2, sbox_y - box_height/2), 
                                      sbox_width, box_height, facecolor='#fce4ec', edgecolor='black', lw=1.5, zorder=2))
        ax.text(pos, sbox_y, r'$x^{-1}$', fontsize=16, ha='center', va='center', zorder=3)
        
        # Arrows from AddRC to Sboxes
        ax.annotate('', xy=(pos, sbox_y + box_height/2), xytext=(pos, addrc_y - box_height/2),
                    arrowprops=dict(facecolor='black', shrink=0.0, width=1.5, headwidth=8))
        
        # Arrows from Sboxes to MixLayer
        ax.annotate('', xy=(pos, mix_y + box_height/2), xytext=(pos, sbox_y - box_height/2),
                    arrowprops=dict(facecolor='black', shrink=0.0, width=1.5, headwidth=8))

    ax.text(center_x + 0.75, sbox_y, r'$\cdots$', fontsize=24, fontweight='bold', ha='center', va='center')

    # MixLayer
    ax.add_patch(patches.Rectangle((center_x - box_width/2, mix_y - box_height/2), 
                                  box_width, box_height, facecolor='#e8f5e9', edgecolor='black', lw=2, zorder=2))
    ax.text(center_x, mix_y, r'MixLayer (MDS / Shuffle Network)', fontsize=16, fontweight='bold', ha='center', va='center', zorder=3)

    # Next State
    ax.text(center_x, out_y, r'Next State $S_{next}$', fontsize=16, fontweight='bold', ha='center', va='center')

    # Arrows between blocks
    ax.annotate('', xy=(center_x, addrc_y + box_height/2), xytext=(center_x, state_y - box_height/2),
                arrowprops=dict(facecolor='black', shrink=0.0, width=1.5, headwidth=8))
    ax.annotate('', xy=(center_x, out_y + 0.3), xytext=(center_x, mix_y - box_height/2),
                arrowprops=dict(facecolor='black', shrink=0.0, width=1.5, headwidth=8))

    plt.title("The Core Permutation Round of WISP", fontsize=18, fontweight='bold', pad=20)
    plt.tight_layout()
    plt.savefig(filename, format='pdf', bbox_inches='tight')
    plt.close()
    print(f"Generated {filename}")

def draw_sponge_construction(filename="wisp_sponge.pdf"):
    fig, ax = plt.subplots(figsize=(12, 4))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5)
    ax.axis('off')

    # Dimensions
    perm_w = 2.0
    perm_h = 2.4
    
    # Position offsets
    gap_x = 4.5
    start_x = 2.0
    center_y = 2.0
    rate_y = center_y + 0.6
    cap_y = center_y - 0.6
    
    # Message injection
    m_y = 3.8

    for i in range(2): # Draw two phases
        x_base = start_x + i * gap_x
        
        # XOR symbol on the rate line
        xor_x = x_base - 1.0
        
        # M input box
        ax.add_patch(patches.Rectangle((xor_x - 0.6, m_y - 0.3), 1.2, 0.6, facecolor='#fff9c4', edgecolor='black', lw=1.5))
        ax.text(xor_x, m_y, f'$M_{i+1}$', fontsize=16, ha='center', va='center')
        
        # XOR symbol
        circle = patches.Circle((xor_x, rate_y), 0.25, fill=True, facecolor='white', edgecolor='black', lw=1.5, zorder=5)
        ax.add_patch(circle)
        ax.plot([xor_x-0.25, xor_x+0.25], [rate_y, rate_y], color='black', lw=1.5, zorder=6)
        ax.plot([xor_x, xor_x], [rate_y-0.25, rate_y+0.25], color='black', lw=1.5, zorder=6)
        
        # Permutation block
        perm_x = x_base
        ax.add_patch(patches.Rectangle((perm_x, center_y - perm_h/2), perm_w, perm_h, facecolor='#bbdefb', edgecolor='black', lw=2))
        ax.text(perm_x + perm_w/2, center_y, r'$\mathcal{P}_{WISP}$', fontsize=20, fontweight='bold', ha='center', va='center')
        
        # Arrow M -> XOR
        ax.annotate('', xy=(xor_x, rate_y + 0.25), xytext=(xor_x, m_y - 0.3), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
        
        # Arrow XOR -> Permutation
        ax.annotate('', xy=(perm_x, rate_y), xytext=(xor_x + 0.25, rate_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
        
        if i == 0:
            # Initial state arrows (from left of XOR)
            ax.annotate('', xy=(xor_x - 0.25, rate_y), xytext=(0.0, rate_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            ax.text(-0.1, rate_y, '0', fontsize=16, fontweight='bold', ha='right', va='center')
            
            ax.annotate('', xy=(perm_x, cap_y), xytext=(0.0, cap_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            ax.text(-0.1, cap_y, '0', fontsize=16, fontweight='bold', ha='right', va='center')
            
            # Label lines
            ax.text(xor_x - 0.8, rate_y + 0.2, 'Rate ($r$)', fontsize=14, ha='center', va='bottom')
            ax.text(xor_x - 0.8, cap_y + 0.2, 'Capacity ($c$)', fontsize=14, ha='center', va='bottom')
            
            # Arrows from Permutation 1 to Phase 2 XOR / Permutation 2
            next_xor_x = start_x + gap_x - 1.0
            
            # Rate line to next XOR
            ax.annotate('', xy=(next_xor_x - 0.25, rate_y), xytext=(perm_x + perm_w, rate_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            # Cap line to next Permutation
            next_perm_x = start_x + gap_x
            ax.annotate('', xy=(next_perm_x, cap_y), xytext=(perm_x + perm_w, cap_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            
        else:
            # Final arrows to the right
            ax.annotate('', xy=(perm_x + perm_w + 1.5, rate_y), xytext=(perm_x + perm_w, rate_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            ax.annotate('', xy=(perm_x + perm_w + 1.5, cap_y), xytext=(perm_x + perm_w, cap_y), arrowprops=dict(facecolor='black', width=1.5, headwidth=8))
            
            # Output label (Squeeze)
            ax.text(perm_x + perm_w + 1.7, rate_y, r'$Z_1$', fontsize=16, fontweight='bold', ha='left', va='center')
            ax.text(perm_x + perm_w + 1.7, cap_y, r'$\cdots$', fontsize=24, ha='left', va='center')

    plt.title("The Sponge Construction of WISP", fontsize=20, fontweight='bold', pad=10)
    plt.savefig(filename, format='pdf', bbox_inches='tight')
    plt.close()
    print(f"Generated {filename}")

if __name__ == "__main__":
    draw_round_function("wisp_round_function.pdf")
    draw_sponge_construction("wisp_sponge.pdf")
