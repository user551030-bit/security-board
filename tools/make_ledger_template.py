# 記入用 Excel を作る（要 openpyxl）。項目は mocks/vuln/index.html の FIELDS を読む
import re,json
from openpyxl import Workbook
from openpyxl.styles import Font,PatternFill,Alignment,Border,Side
from openpyxl.utils import get_column_letter as L
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.formatting.rule import CellIsRule,FormulaRule
src=open('C:/work/PG security/mocks/vuln/index.html',encoding='utf-8').read()
F=json.loads(re.search(r'/\*FIELDS-BEGIN\*/(.*?)/\*FIELDS-END\*/',src,re.S)[1])
BOX=["基本","連絡先","重要度","置き場所と入口","部品","つながり","契約と対応"]
SN=[f"{i+1}_{b}" for i,b in enumerate(BOX)]
N=37; H=4; EX=5; R0=6; R1=R0+N-1; M1=505
f0='Meiryo UI'; line=Side(style='thin',color='D0D7DE'); bd=Border(left=line,right=line,top=line,bottom=line)
COL={0:'44546A',1:'1F4E79',2:'2B7A5B',3:'7A5A8C'}
wb=Workbook(); g=wb.active; g.title='はじめに'
def cell(ws,r,c,v=None,b=False,color='1F2A37',fill=None,size=10,wrap=True,border=True,it=False,h=None):
    x=ws.cell(r,c,v); x.font=Font(name=f0,size=size,bold=b,color=color,italic=it)
    x.alignment=Alignment(vertical='center',wrap_text=wrap,horizontal=h)
    if fill:x.fill=PatternFill('solid',fgColor=fill)
    if border:x.border=bd
    return x
def sheet(i,cols,multi,note):
    """cols: (見出し, 段階, 例, 選択肢, 幅)"""
    ws=wb.create_sheet(SN[i]); ws.sheet_view.showGridLines=False
    cell(ws,1,1,f"{i+1}．{BOX[i]}",b=True,size=14,color='1F4E79',wrap=False,border=False)
    cell(ws,2,1,note,color='5B6776',wrap=False,border=False)
    allc=[('番号',0,'SYS-99',None,10),('システム名',0,'（例）見本システム',None,24)]+cols+[('確認した日',0,'2026/12/22',None,13),('確認した人',0,'山田 太郎',None,14),('メモ',0,'',None,30)]
    last=M1 if multi else R1
    for c,(h,s,ex,op,w) in enumerate(allc,1):
        cell(ws,3,c,f"第{s}段階" if s else None,color='FFFFFF',fill=COL[s],size=9,h='center')
        cell(ws,H,c,h,b=True,color='FFFFFF',fill=COL[s],h='center')
        cell(ws,EX,c,ex,color='7D8794',fill='F3F5F8',it=True)
        ws.column_dimensions[L(c)].width=w
        if op:
            dv=DataValidation(type='list',formula1='"'+','.join(op+['不明'])+'"',allow_blank=True,showErrorMessage=True,errorTitle='一覧から選んでください',error='一覧にある言葉を選んでください。分からないときは「不明」を選びます。')
            ws.add_data_validation(dv); dv.add(f"{L(c)}{R0}:{L(c)}{last}")
    n=len(allc); dc=n-2
    for r in range(R0,last+1):
        for c in range(1,n+1): cell(ws,r,c)
        ws.cell(r,dc).number_format='yyyy/m/d'
        if i==0: ws.cell(r,1).value=f"SYS-{r-R0+1:02d}"
        elif not multi: ws.cell(r,1).value=f"='{SN[0]}'!A{r}"
        if i: 
            ws.cell(r,2).value=f"=IF(A{r}=\"\",\"\",IFERROR(INDEX('{SN[0]}'!$B${R0}:$B${R1},MATCH(A{r},'{SN[0]}'!$A${R0}:$A${R1},0))&\"\",\"\"))"
            ws.cell(r,2).fill=PatternFill('solid',fgColor='F3F5F8')
    if multi:
        for col in multi:
            dv=DataValidation(type='list',formula1=f"'{SN[0]}'!$A${R0}:$A${R1}",allow_blank=True); ws.add_data_validation(dv); dv.add(f"{col}{R0}:{col}{last}")
    ws.conditional_formatting.add(f"C{R0}:{L(n-3)}{last}",CellIsRule(operator='equal',formula=['"不明"'],fill=PatternFill('solid',bgColor='FFF3D1'),font=Font(color='9A6B00',bold=True)))
    ws.row_dimensions[H].height=32; ws.freeze_panes=ws.cell(R0,3)
    ws.page_setup.orientation='landscape'; ws.page_setup.fitToWidth=1; ws.page_setup.fitToHeight=0; ws.sheet_properties.pageSetUpPr.fitToPage=True
    ws.print_title_rows=f'{H}:{H}'
    return ws
def fc(b,skip=()): return [(f['l'],f['s'],f['ex'],f.get('o'),max(16,min(30,len(f['ex'])*2+4))) for f in F if f['b']==b and f['k'] not in skip]
one='1システム1行です。分からない項目は空欄にせず「不明」と書いてください。空欄は「まだ調べていない」の意味になります。'
sheet(0,[('分類',1,'店舗系',["店舗系","受発注・物流系","決済・会計系","本部・共通系"],16)]+fc(1),None,one)
sheet(1,[('役割',1,'システム責任者',["システム責任者","運用担当","ベンダーの窓口","夜間・休日の連絡先"],20),('氏名・窓口名',1,'山田 太郎',None,20),('会社・部署',1,'○○システム部',None,22),('電話',1,'03-0000-0000',None,17),('メール',1,'taro@example.com',None,26)],['A'],'1人1行です。同じシステムを何行書いても構いません。4つの役割がそろうのが目標です。')
sheet(2,fc(3),None,one); sheet(3,fc(4),None,one)
sheet(4,[('層',2,'ミドルウェア',["サーバー・機器","OS","ミドルウェア","ライブラリ","その他"],16)]+fc(5),['A'],'製品1つにつき1行です。製品名だけ分かるときは、版に「不明」と書いて登録してください。それだけでも脆弱性に気づけます。')
sheet(5,[('向き',3,'受け取る',["受け取る","渡す"],12),('相手の番号',3,'SYS-17',None,14),('相手の名前（社外のとき）',3,'',None,24),('やり取りする中身',3,'商品の情報',None,24)],['A','D'],'つながり1本につき1行です。片方のシステムで書けば、相手側では書かなくて構いません。')
sheet(6,fc(6,('in','out'))+fc(7),None,'1システム1行です。主な契約について書いてください。分からない項目は「不明」と書きます。ログインの仕組みもここに書きます。')
# 埋まり具合
ws=wb.create_sheet('埋まり具合',1); ws.sheet_view.showGridLines=False
cell(ws,1,1,'埋まり具合（自動で計算されます。ここには入力しません）',b=True,size=14,color='1F4E79',wrap=False,border=False)
cell(ws,2,1,'割合は「分かった」項目の割合です。「不明」と空欄は数えません。',color='5B6776',wrap=False,border=False)
hd=['番号','システム名','1 基本','3 重要度','4 置き場所と入口','7 契約と対応','2 連絡先\n（そろった役割／4）','5 部品\n（製品の数）','5 部品\n（版が分かった割合）','6 つながり\n（本数）','「不明」の数']
for c,h in enumerate(hd,1):
    cell(ws,H,c,h,b=True,color='FFFFFF',fill='1F4E79',h='center'); ws.column_dimensions[L(c)].width=[10,24,11,11,17,14,19,13,20,13,12][c-1]
ws.row_dimensions[H].height=36
single={3:(0,'C','F'),4:(2,'C','G'),5:(3,'C','F'),6:(6,'C','G')}
for r in range(R0-1,R0-1+N):
    q=r+1
    cell(ws,r,1,f"='{SN[0]}'!A{q}"); cell(ws,r,2,f"='{SN[0]}'!B{q}&\"\"")
    for c,(i,a,b) in single.items():
        rg=f"'{SN[i]}'!{a}{q}:{b}{q}"; k=ord(b)-ord(a)+1
        cell(ws,r,c,f'=(COUNTA({rg})-COUNTIF({rg},"不明"))/{k}',h='center').number_format='0%'
    s=f"'{SN[1]}'!"; roles=["システム責任者","運用担当","ベンダーの窓口","夜間・休日の連絡先"]
    cell(ws,r,7,'='+'+'.join(f'(COUNTIFS({s}$A${R0}:$A${M1},$A{r},{s}$C${R0}:$C${M1},"{x}",{s}$D${R0}:$D${M1},"<>",{s}$D${R0}:$D${M1},"<>不明")>0)' for x in roles),h='center')
    p=f"'{SN[4]}'!"; pid=f"{p}$A${R0}:$A${M1},$A{r}"; pn=f"{p}$D${R0}:$D${M1}"; pv=f"{p}$E${R0}:$E${M1}"
    cell(ws,r,8,f'=COUNTIFS({pid},{pn},"<>",{pn},"<>不明")',h='center')
    cell(ws,r,9,f'=IF(H{r}=0,"—",COUNTIFS({pid},{pn},"<>",{pn},"<>不明",{pv},"<>",{pv},"<>不明")/H{r})',h='center').number_format='0%'
    t=f"'{SN[5]}'!"
    cell(ws,r,10,f'=COUNTIF({t}$A${R0}:$A${M1},$A{r})+COUNTIF({t}$D${R0}:$D${M1},$A{r})',h='center')
    unk='+'.join(f"COUNTIF('{SN[i]}'!{a}{q}:{b}{q},\"不明\")" for i,a,b in single.values())
    for i,cols in ((1,'DEFG'),(4,'DEFG')):
        unk+=''.join(f"+COUNTIFS('{SN[i]}'!$A${R0}:$A${M1},$A{r},'{SN[i]}'!${c}${R0}:${c}${M1},\"不明\")" for c in cols)
    cell(ws,r,11,'='+unk,h='center')
e=R0-2+N; grn=PatternFill('solid',bgColor='E3F4EA'); yel=PatternFill('solid',bgColor='FFF3D1')
ws.conditional_formatting.add(f'C5:F{e}',CellIsRule(operator='greaterThanOrEqual',formula=['1'],fill=grn))
ws.conditional_formatting.add(f'C5:F{e}',CellIsRule(operator='between',formula=['0.01','0.99'],fill=yel))
ws.conditional_formatting.add(f'G5:G{e}',CellIsRule(operator='equal',formula=['4'],fill=grn))
ws.freeze_panes='C5'
# はじめに
g.sheet_view.showGridLines=False
for c,w in zip('ABCDEF',(24,26,10,44,22,28)): g.column_dimensions[c].width=w
cell(g,1,1,'システム台帳 記入用シート（たたき台）',b=True,size=16,color='1F4E79',wrap=False,border=False)
for k,t in enumerate(['1．左から順に、色のついた見出しのシートへ記入します。灰色の行は記入例です（集計には入りません）。',
 '2．分からない項目は「不明」と書きます。空欄は「まだ調べていない」の意味です。調べた人が分かるよう、確認した日と人も書きます。',
 '3．全部を一度に埋めません。第1段階を全システム → 第2段階を重要度「高」から → 第3段階の順に進めます。',
 '4．シートどうしは「番号」（SYS-01 など）でつながっています。番号は変えないでください。'],3): cell(g,k,1,t,wrap=False,border=False)
for k,(s,t) in enumerate([(1,'連絡がつき、優先順位をつけられる'),(2,'脆弱性に該当するか判定できる'),(3,'影響の広がりと、直す段取りまで見える')],8):
    cell(g,k,1,f'第{s}段階',b=True,color='FFFFFF',fill=COL[s],h='center'); cell(g,k,2,t,wrap=False,border=False)
for c,h in enumerate(['箱','項目','段階','なぜ要るか','聞く相手','記入例'],1): cell(g,12,c,h,b=True,color='FFFFFF',fill='44546A',h='center')
for r,f in enumerate(F,13):
    for c,v in enumerate([f"{f['b']}．{BOX[f['b']-1]}",f['l'],f"第{f['s']}",f['why'],f['ask'],f['ex']],1): cell(g,r,c,v,b=c==2,h='center' if c==3 else None)
g.freeze_panes='A13'
for i,n in enumerate(SN): wb[n].sheet_properties.tabColor=['1F4E79','1F4E79','1F4E79','7A5A8C','2B7A5B','7A5A8C','7A5A8C'][i]
wb.save('C:/work/PG security/mocks/vuln/ledger-template.xlsx'); print(len(F),wb.sheetnames)
