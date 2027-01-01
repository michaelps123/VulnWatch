from streamlit.testing.v1 import AppTest
from time import monotonic
from presentation import PAGES
import json
app=AppTest.from_file('dashboard_full.py',default_timeout=150)
def check(name):
    assert not app.exception and not app.error,(name,[e.message for e in app.exception],app.error)
    assert len(app.sidebar.radio)==1 and len(app.sidebar.caption)>=5,name
    assert app.sidebar[0].label=='View',name
    assert app.sidebar[len(app.sidebar.children)-1].label=='License and redistribution',name
    assert len(app.get('popover'))==1,name
    charts=app.get('plotly_chart')
    print(name,'OK',len(charts),'charts',flush=True)
    for chart in charts:
        graph=json.loads(chart.proto.spec)
        assert all(t['type']!='scattergl' for t in graph['data']),name
        assert graph['data'],name
def button(label):
    next(b for b in app.button if b.label==label).click().run()
app.run()
check('My Briefing')
app.sidebar.radio[0].set_value('Overview').run()
check('Overview')
assert app.sidebar.radio[0].options==list(PAGES)
assert [x.value for x in app.subheader][:2]==['Monthly CVE Publications','Cumulative CVE Publications']
print([x.value for x in app.metric])
for name in list(PAGES)[2:-1]:
    app.sidebar.radio[0].set_value(name).run()
    check(name)
    assert app.title[0].value==name,(name,app.title[0].value)
    if name=='CVSS Versions':
        fig=json.loads(app.get('plotly_chart')[-1].proto.spec)
        assert fig['layout']['xaxis']['type']=='category'
    if name=='Scoring Variations':
        print(app.selectbox(key='same_version').options,flush=True)
        app.radio(key='section').set_value('Cross-Source Analysis').run()
        check('Cross-Source Analysis')
        app.radio(key='section').set_value('Trends').run()
    if name=='Change Intelligence':
        for mode in ('Compare Periods','Historical Trends','Saved Reports'):
            app.radio(key='activity').set_value(mode).run()
            if mode=='Compare Periods':
                if any(b.label=='Compare snapshots' for b in app.button):
                    button('Compare snapshots')
                    assert any(m.label=='New publications' for m in app.metric),app.exception
                else: assert any('second snapshot' in i.value for i in app.info)
            check(mode)
app.sidebar.radio[0].set_value('Data Sources & Methodology').run()
check('Data Sources & Methodology')
assert app.title[0].value=='Data Sources & Methodology'
if any(r.key=='data_section' for r in app.radio):app.radio(key='data_section').set_value('Sources & Reports').run()
button('Prepare cohort report')
check('Report')
