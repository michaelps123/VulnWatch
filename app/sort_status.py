"""Show the published order and follow Streamlit's client-side header sort."""
from html import escape
from pathlib import Path
import streamlit as st

def install():
    st.html(Path(__file__).with_name('sort_status.html'),unsafe_allow_javascript=True)

def grid(render,frame,*,order=None,**kwargs):
    # Never change the displayed rows or their selection indices.
    with st.container(gap=None):
        label=order or 'Original order'
        if hasattr(frame,'empty') and frame.empty:
            label='No rows'
        prefix='Sorted by' if order and label!='No rows' else ''
        st.html('<div class="vw-order" role="status" aria-live="polite" aria-atomic="true">'
                '<span>'+prefix+'</span> <strong>'+escape(label)+'</strong></div>')
        return render(frame,**kwargs)
