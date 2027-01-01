import drilldown
"""Display paired scores without browser canvas readback or WebGL."""
import math
import plotly.graph_objects as go

def density(pairs,left,right):
    cells=pairs.groupby(['a','b']).size().reset_index(name='count').sort_values('count')
    counts=cells['count'].tolist()
    fig=go.Figure(go.Scatter(
        x=cells.a.tolist(),y=cells.b.tolist(),mode='markers',customdata=counts,
        marker=dict(size=[5+3*math.log10(n) for n in counts],opacity=.85,
                    color='#279bd7',line=dict(width=.45,color='#145484')),
        hovertemplate=left+' %{x:.1f}<br>'+right+' %{y:.1f}<br>%{customdata:,d} CVEs<extra></extra>'))
    fig.add_shape(type='line',x0=0,y0=0,x1=10,y1=10,layer='below',
                  line=dict(color='#999999',width=1,dash='dash'))
    axes=dict(range=[-.35,10.35],dtick=1,zeroline=False)
    fig.update_xaxes(title=left+' CVSS Score',**axes)
    fig.update_yaxes(title=right+' CVSS Score',**axes)
    return fig

def ranked(pairs,include_zero):
    rows=pairs if include_zero else pairs.loc[pairs.a.ne(0)]
    return rows.sort_values('delta',key=lambda x:x.abs(),ascending=False,kind='stable').head(500)

def show_pairs(pairs,left,right):
    import streamlit as st
    st.subheader('Largest CVSS Score Differences')
    zeros=int(pairs.a.eq(0).sum())
    show=False
    if zeros:
        show=st.checkbox(f'Include {left} scores of 0.0 ({zeros:,} CVEs)',value=False,key='paired_zero_'+left+right)
        st.caption('A reported 0.0 is a scored assessment and remains in the charts, totals and complete CSV.')
    rows=ranked(pairs,show)
    st.caption(f'Showing {len(rows):,} CVEs ranked by absolute difference, with signed differences calculated as {right} minus {left}.')
    if rows.empty:
        st.info('Include zero scores to see these pairs.')
        return
    drilldown.table(rows.rename(columns={'cve_id':'CVE','published':'Published','cna':'CNA',
        'a':left+' Score','b':right+' Score','delta':'Difference'}),hide_index=True,
        column_config={k:st.column_config.NumberColumn(format='%.1f') for k in (left+' Score',right+' Score','Difference')},order='Difference ↓ (absolute value)')
