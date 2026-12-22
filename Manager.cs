using System;
using System.Drawing;
using System.Windows.Forms;
using System.IO;
using System.Linq;
using System.ServiceProcess;

class Manager : Form {
    readonly Color ink=Color.FromArgb(23,43,65), blue=Color.FromArgb(21,87,156);
    Label service,update,note;
    ListView[] lists=new ListView[2];
    Label zoneCaption;
    TextBox search;
    Tuple<string,string>[][] cached=new Tuple<string,string>[2][];
    Label[] titles=new Label[2];
    TextBox[] fields=new TextBox[2];
    Timer timer=new Timer{Interval=4000};
    Label Caption(string text,int x,int y,int width,int height,float size,bool bold,Color color) {
        var label=new Label{Text=text,Bounds=new Rectangle(x,y,width,height),ForeColor=color,
            Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular),TextAlign=ContentAlignment.MiddleLeft};
        Controls.Add(label); return label;
    }
    Button ActionButton(string text,int x,int y,int width,Color color,EventHandler click) {
        var btn=new Button{Text=text,Bounds=new Rectangle(x,y,width,34),FlatStyle=FlatStyle.Flat,
            BackColor=color,ForeColor=Color.White,Cursor=Cursors.Hand};
        btn.FlatAppearance.BorderSize=0; btn.Click+=click; Controls.Add(btn); return btn;
    }
    Manager() {
        Text="RDPGuard Manager"; Icon=SystemIcons.Shield; StartPosition=FormStartPosition.CenterScreen;
        Font=new Font("Segoe UI",10); BackColor=Color.FromArgb(244,247,251);
        ClientSize=new Size(828,588); FormBorderStyle=FormBorderStyle.FixedDialog; MaximizeBox=false;
        Caption("RDPGuard",20,10,168,40,19,true,ink);
        service=Caption("",195,15,290,34,10,true,ink);
        ActionButton("GitHub publishing",516,14,168,ink,Publishing);
        ActionButton("Refresh",694,14,114,blue,delegate { Reload(); });
        Caption("5 failures in 10 minutes or 6 total    /    All ports and protocols    /    Both directions",22,52,786,26,10,false,ink);
        Caption("Search IP",20,86,94,34,10,true,ink);
        search=new TextBox{Bounds=new Rectangle(116,90,590,28),AccessibleName="Search IP in blocked and allowed lists"};
        Controls.Add(search);
        ActionButton("Clear",718,86,90,blue,delegate { search.Clear(); search.Focus(); });
        search.TextChanged+=delegate { RenderLists(); };
        search.KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.KeyCode==Keys.Escape) { e.SuppressKeyPress=true; search.Clear(); }
        };
        KeyPreview=true;
        KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.Control && e.KeyCode==Keys.F) { e.SuppressKeyPress=true; search.Focus(); search.SelectAll(); }
        };
        PanelFor(0,20,Color.FromArgb(170,49,53));
        PanelFor(1,424,Color.FromArgb(12,113,87));
        note=Caption("Allowed addresses take priority. Changes normally apply in a few seconds.",20,492,788,42,10,false,ink);
        zoneCaption=Caption("",20,457,788,34,10,true,ink);
        update=Caption("",20,532,602,48,9,false,ink);
        ActionButton("Check for updates",638,538,170,blue,CheckNow);
        timer.Tick+=delegate { Reload(); }; Shown+=delegate { Reload(); timer.Start(); };
        FormClosed+=delegate { timer.Dispose(); };
    }
    void Publishing(object sender,EventArgs args) {
        using(var dialog=new Form {Text="GitHub publishing",Icon=Icon,Font=Font,BackColor=BackColor,
            ClientSize=new Size(536,320),FormBorderStyle=FormBorderStyle.FixedDialog,
            StartPosition=FormStartPosition.CenterParent,MaximizeBox=false,MinimizeBox=false}) {
            var info=new Label {Bounds=new Rectangle(18,14,500,80),ForeColor=ink,
                Text="Public blocked IPs will be added to GitHub history. Trusted and private addresses are excluded. Select only henrycraythorne/RDPGuard and give Contents read and write access. This also permits code changes."};
            var link=new LinkLabel {Bounds=new Rectangle(18,99,500,24),Text="Open GitHub to create a fine-grained token",LinkColor=blue};
            link.LinkClicked+=delegate {
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://github.com/settings/personal-access-tokens/new?name=RDPGuard%20publisher&target_name=henrycraythorne&expires_in=90&contents=write") { UseShellExecute=true }); }
                catch { MessageBox.Show(dialog,"Open the token setup link in README.md."); }
            };
            var label=new Label {Bounds=new Rectangle(18,130,500,24),Text=Guard.Configured?
                "Token configured. Paste a replacement to rotate it.":"Paste a token for this server."};
            var box=new TextBox {Bounds=new Rectangle(18,157,500,28),UseSystemPasswordChar=true,MaxLength=512,AccessibleName="GitHub token"};
            var status=new Label {Bounds=new Rectangle(18,194,500,62),Text="Stored locally with Windows encryption. Do not share the token.",ForeColor=ink};
            var save=new Button {Bounds=new Rectangle(327,265,191,36),Text="Save and publish",BackColor=blue,ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
            var disable=new Button {Bounds=new Rectangle(18,265,176,36),Text="Disable publishing",Enabled=Guard.Configured};
            bool busy=false;
            dialog.FormClosing+=delegate(object o,FormClosingEventArgs e){ if(busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
            disable.Click+=delegate {
                try { Guard.DisableSharing(); note.Text="Publishing disabled. Revoke unused tokens on GitHub."; dialog.Close(); }
                catch { status.Text="Could not remove the stored credential. Check local permissions."; }
            };
            save.Click+=async delegate {
                string token=box.Text.Trim(); box.Clear(); box.ClearUndo();
                busy=true; save.Enabled=disable.Enabled=box.Enabled=false;
                status.Text="Checking access to the shared list...";
                try {
                    await System.Threading.Tasks.Task.Run(()=>Guard.ConfigureSharing(token));
                    note.Text="Token saved. Read access verified. Check Guard.log after the first upload to confirm write access.";
                    busy=false; dialog.Close();
                } catch(ArgumentException) { status.Text="Paste a fine-grained token from GitHub."; }
                catch { status.Text="Could not verify or store the token. Check GitHub access, the network and local permissions."; }
                finally {
                    token=null; busy=false;
                    if(!dialog.IsDisposed) { save.Enabled=box.Enabled=true; disable.Enabled=Guard.Configured; }
                }
            };
            dialog.Controls.AddRange(new Control[]{info,link,label,box,status,disable,save});
            dialog.ActiveControl=box;
            dialog.ShowDialog(this);
        }
    }
    async void CheckNow(object sender,EventArgs args) {
        var button=(Button)sender;
        button.Enabled=false; button.Text="Checking...";
        note.Text="Checking GitHub. A newer version will install immediately.";
        try {
            Version latest=await System.Threading.Tasks.Task.Run(()=>Guard.FetchLatest());
            if(IsDisposed) return;
            if(latest<=Guard.Current) {
                note.Text="No newer version available.";
                File.WriteAllText("UpdateStatus.txt","Up to date   |   "+DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm")+" UTC");
                Reload();
                return;
            }
            string script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Deploy.ps1");
            if(!File.Exists(script)) throw new FileNotFoundException("Missing Deploy.ps1. Reinstall using the GitHub Pages command.");
            var start=new System.Diagnostics.ProcessStartInfo {
                FileName=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments="-NoProfile -ExecutionPolicy Bypass -File \""+script+"\" -ManagerPid "+System.Diagnostics.Process.GetCurrentProcess().Id+" -ExpectedVersion "+latest,
                UseShellExecute=false, CreateNoWindow=true
            };
            using(var updater=System.Diagnostics.Process.Start(start)) {
                if(updater==null) throw new Exception("Unable to start the updater.");
            }
            Close();
        } catch(Exception ex) {
            if(!IsDisposed) note.Text="Update failed: "+ex.Message;
        } finally {
            if(!IsDisposed) { button.Text="Check for updates"; button.Enabled=true; }
        }
    }
    void PanelFor(int i,int x,Color color) {
        titles[i]=Caption("",x,138,384,32,12,true,color);
        var field=fields[i]=new TextBox{Bounds=new Rectangle(x,179,299,28),AccessibleName=i==0?"IP to block":"IP to allow"};
        Controls.Add(field);
        var add=ActionButton(i==0?"Block":"Allow",x+306,175,78,color,delegate { Change(i,true); });
        field.KeyDown+=delegate(object sender,KeyEventArgs e) { if(e.KeyCode==Keys.Enter) {e.SuppressKeyPress=true;add.PerformClick();} };
        var list=lists[i]=new ListView{Bounds=new Rectangle(x,221,384,184),View=View.Details,
            FullRowSelect=true,MultiSelect=false,HideSelection=false,ShowItemToolTips=true,
            HeaderStyle=ColumnHeaderStyle.Nonclickable,BorderStyle=BorderStyle.FixedSingle,
            ForeColor=ink,AccessibleName=i==0?"Blocked IPs":"Allowed IPs"};
        list.Columns.Add("IP address",174);
        list.Columns.Add("Added (server time)",185);
        Controls.Add(list);
        ActionButton("Remove selected",x,416,384,ink,delegate { Change(i,false); });
    }
    void Change(int i,bool add) {
        string ip=add?fields[i].Text.Trim():(lists[i].SelectedItems.Count==0?null:lists[i].SelectedItems[0].Text);
        if(String.IsNullOrEmpty(ip)) { MessageBox.Show(add?"Enter an IP address.":"Select an address first."); return; }
        string action=add?(i==0?"Block all traffic to and from ":"Exempt from automatic blocking: "):(i==0?"Unblock ":"Remove exemption for ");
        if(MessageBox.Show(this,action+ip+"?","Confirm change",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        try {
            Guard.Edit(i==1,add,ip);
            if(add) fields[i].Clear();
            note.Text="Saved "+ip+". Check Guard.log to confirm firewall synchronization.";
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,"Change failed"); }
        Reload();
    }
    void RenderLists() {
        for(int i=0;i<2;i++) {
            if(cached[i]==null) continue;
            var rows=Guard.FilterRows(cached[i],search.Text); var list=lists[i];
            string count=rows.Length.ToString();
            if(!String.IsNullOrWhiteSpace(search.Text)) count+=" of "+cached[i].Length;
            titles[i].Text=(i==0?"Blocked":"Allowed")+"  ("+count+")";
            if(list.Items.Cast<ListViewItem>().Select(item=>Tuple.Create(item.Text,item.SubItems[1].Text)).SequenceEqual(rows)) continue;
            string selected=list.SelectedItems.Count==0?null:list.SelectedItems[0].Text;
            list.BeginUpdate();
            try {
                list.Items.Clear();
                foreach(var row in rows) {
                    var entry=new ListViewItem(new[]{row.Item1,row.Item2}) { ToolTipText=row.Item1+"  |  "+row.Item2 };
                    list.Items.Add(entry);
                    if(row.Item1==selected) entry.Selected=true;
                }
            } finally { list.EndUpdate(); }
            if(list.SelectedItems.Count>0) list.SelectedItems[0].EnsureVisible();
        }
    }
    void Reload() {
        try { using(var sc=new ServiceController("RdpGuard")) service.Text="Service: "+sc.Status; }
        catch { service.Text="Service unavailable"; }
        try {
            var zone=Guard.ServerZone();
            zoneCaption.Text="Server time zone: "+zone.Id;
            cached[0]=Guard.Rows(false,zone);
            cached[1]=Guard.Rows(true,zone);
            RenderLists();
            update.Text="v"+Guard.Current.ToString(3)+"    |    "+(File.Exists("UpdateStatus.txt")?Guard.LocalStatus(File.ReadAllText("UpdateStatus.txt"),zone):"Waiting for update check");
        } catch(Exception ex) { note.Text=ex.Message; }
    }
    [STAThread] static void Main() {
        Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
        Application.EnableVisualStyles();
        Application.Run(new Manager());
    }
}
