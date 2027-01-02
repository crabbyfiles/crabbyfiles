package com.crabbyfiles.browser;
import android.app.Activity; import android.graphics.Color; import android.graphics.drawable.GradientDrawable; import android.os.Bundle; import android.util.Size;
import android.view.*; import android.widget.*;
import org.servo.servoview.JNIServo;
/**
 * Servo fallback surface. Own engine is default (MainActivity);
 * this activity opens only for JS-heavy sites in AUTO mode or
 * explicit user toggle. Servo is MPL-2.0 with some C deps —
 * scoped Browser exception, not pure Rust. No telemetry.
 */
public class ServoFallbackActivity extends Activity implements JNIServo.Callbacks, SurfaceHolder.Callback {
  JNIServo servo; java.util.concurrent.ExecutorService gl=java.util.concurrent.Executors.newSingleThreadExecutor();
  void onGl(Runnable r){gl.execute(()->{try{r.run();}catch(Throwable t){android.util.Log.e("CrabbyServo","gl call failed",t);}});} EditText url; EditText imeEditor; SurfaceView surface; String currentUrl; boolean windowAdded=false; volatile boolean frameDirty=true; volatile boolean paintingPaused=false;
  String initial="https://m.youtube.com/";
  protected void onCreate(Bundle b){ super.onCreate(b);
    String extra=getIntent()!=null?getIntent().getStringExtra("url"):null;
    if(extra!=null&&!extra.isEmpty()) initial=extra;
    else if(getIntent()!=null&&getIntent().getData()!=null) initial=getIntent().getData().toString();
    currentUrl=initial;
    // Clean modern toolbar matching MainActivity: one row,
    // pill omnibox, small engine badge pill inside it.
    // Badge tap returns to own engine (default).
    float den=getResources().getDisplayMetrics().density;
    java.util.function.IntFunction<Integer> dp=v->(int)(v*den);
    LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.BLACK);
    LinearLayout bar=new LinearLayout(this); bar.setOrientation(LinearLayout.HORIZONTAL);
    bar.setGravity(Gravity.CENTER_VERTICAL); bar.setPadding(dp.apply(12),dp.apply(10),dp.apply(12),dp.apply(8));
    LinearLayout pillBox=new LinearLayout(this); pillBox.setOrientation(LinearLayout.HORIZONTAL);
    pillBox.setGravity(Gravity.CENTER_VERTICAL); pillBox.setPadding(dp.apply(6),dp.apply(4),dp.apply(8),dp.apply(4));
    GradientDrawable pillBg=new GradientDrawable(); pillBg.setShape(GradientDrawable.RECTANGLE);
    pillBg.setCornerRadius(dp.apply(28)); pillBg.setColor(Color.rgb(18,18,18)); pillBox.setBackground(pillBg);
    TextView badge=new TextView(this); badge.setText("\u25cf Servo"); badge.setTextSize(11);
    badge.setTextColor(Color.rgb(251,146,60)); badge.setGravity(Gravity.CENTER);
    badge.setPadding(dp.apply(10),dp.apply(5),dp.apply(10),dp.apply(5));
    GradientDrawable badgeBg=new GradientDrawable(); badgeBg.setShape(GradientDrawable.RECTANGLE);
    badgeBg.setCornerRadius(dp.apply(20)); badgeBg.setColor(Color.argb(38,234,88,12)); badge.setBackground(badgeBg);
    badge.setContentDescription("Servo fallback engine. Tap to return to own engine.");
    badge.setOnClickListener(v->finish());
    url=new EditText(this); url.setText(initial); url.setSingleLine(true); url.setTextSize(15);
    url.setTextColor(Color.WHITE); url.setHintTextColor(Color.rgb(170,170,170));
    url.setBackgroundColor(Color.TRANSPARENT); url.setPadding(dp.apply(10),dp.apply(8),dp.apply(4),dp.apply(8));
    url.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_GO);
    Runnable goAction=()->{ String u=url.getText().toString().trim(); if(!u.startsWith("http")) u="https://"+u; String fu=u; onGl(()->servo.loadUri(fu)); };
    url.setOnEditorActionListener((v,a,e)->{ goAction.run(); return true; });
    TextView go=new TextView(this); go.setText("\u2192"); go.setTextSize(20); go.setTextColor(Color.WHITE);
    go.setGravity(Gravity.CENTER); go.setMinWidth(dp.apply(44)); go.setMinHeight(dp.apply(44));
    go.setContentDescription("Go"); go.setOnClickListener(v->goAction.run());
    TextView reload=new TextView(this); reload.setText("\u21bb"); reload.setTextSize(18);
    reload.setTextColor(Color.WHITE); reload.setGravity(Gravity.CENTER);
    reload.setMinWidth(dp.apply(40)); reload.setMinHeight(dp.apply(44));
    reload.setContentDescription("Reload");
    reload.setOnClickListener(v->{frameDirty=true; onGl(()->servo.reload());});
    TextView dl=new TextView(this); dl.setText("\u2b07"); dl.setTextSize(16);
    dl.setTextColor(Color.WHITE); dl.setGravity(Gravity.CENTER);
    dl.setMinWidth(dp.apply(40)); dl.setMinHeight(dp.apply(44));
    dl.setContentDescription("Download this page/file");
    dl.setOnClickListener(v->confirmDownload());
    pillBox.addView(badge);
    pillBox.addView(url,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1));
    bar.addView(pillBox,new LinearLayout.LayoutParams(0,ViewGroup.LayoutParams.WRAP_CONTENT,1));
    bar.addView(reload); bar.addView(dl); bar.addView(go);
    surface=new SurfaceView(this); surface.getHolder().addCallback(this);
    surface.setOnTouchListener((v,e)->{ frameDirty=true; if(servo==null) return false; int id=e.getPointerId(e.getActionIndex());
      float x=e.getX(e.getActionIndex()),y=e.getY(e.getActionIndex());
      switch(e.getActionMasked()){case MotionEvent.ACTION_DOWN:case MotionEvent.ACTION_POINTER_DOWN:onGl(()->servo.touchDown(x,y,id));break;
      case MotionEvent.ACTION_MOVE:onGl(()->servo.touchMove(x,y,id));break;case MotionEvent.ACTION_UP:case MotionEvent.ACTION_POINTER_UP:onGl(()->servo.touchUp(x,y,id));break;
      case MotionEvent.ACTION_CANCEL:onGl(()->servo.touchCancel(x,y,id));break;} return true;});
    // Hidden IME editor: Servo asks onImeShow when a page
    // field focuses; typed chars go to Servo as keydown/keyup
    // (keycode, unicode). Backspace/enter handled explicitly.
    imeEditor=new EditText(this); imeEditor.setAlpha(0f);
    imeEditor.setSingleLine(true);
    imeEditor.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
    imeEditor.addTextChangedListener(new android.text.TextWatcher(){
      public void beforeTextChanged(CharSequence s,int a,int b,int c){}
      public void onTextChanged(CharSequence s,int a,int b,int c){
        for(int i=a;i<a+c;i++){ final char ch=s.charAt(i);
          onGl(()->{servo.keydown(0,ch); servo.keyup(0,ch);}); }
        if(b>c){ onGl(()->{servo.keydown(67,0); servo.keyup(67,0);}); }
        frameDirty=true;
      }
      public void afterTextChanged(android.text.Editable e){
        if(e.length()>64){ imeEditor.removeTextChangedListener(this);
          e.clear(); imeEditor.addTextChangedListener(this); } }
    });
    imeEditor.setOnKeyListener((v,code,ev)->{
      if(ev.getAction()==KeyEvent.ACTION_DOWN&&
         (code==KeyEvent.KEYCODE_DEL||code==KeyEvent.KEYCODE_ENTER)){
        onGl(()->{servo.keydown(code,code==KeyEvent.KEYCODE_ENTER?'\n':0);
                   servo.keyup(code,0);}); frameDirty=true; return true; }
      return false; });
    root.addView(bar);
    root.addView(imeEditor,new LinearLayout.LayoutParams(1,1));
    root.addView(surface,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,0,1));
    setContentView(root);
    servo=new JNIServo();
    onGl(()->servo.init(this,null,initial,null,false,this));
    // Dirty-driven frame loop: was a fixed 50ms tick (20fps
    // ceiling, choppy scroll) running even when idle. Now
    // wakeup/touch/load mark dirty and frames run at ~60fps
    // only while there is work; idle costs nothing.
    new Thread(()->{ while(!isFinishing()){
      if(windowAdded&&frameDirty){ frameDirty=false;
        onGl(()->{servo.performUpdates(); servo.doFrame();});
        try{Thread.sleep(16);}catch(Exception e){}
      } else { try{Thread.sleep(50);}catch(Exception e){} } } }).start();
  }
  public void surfaceCreated(SurfaceHolder h){}
  public void surfaceChanged(SurfaceHolder h,int f,int w,int ht){ Size s=new Size(w,ht);
    if(!windowAdded){ float d=getResources().getDisplayMetrics().density; android.view.Surface sf=h.getSurface();
      onGl(()->servo.addPlatformWindow(s,d,sf)); windowAdded=true; }
    else { android.view.Surface sf=h.getSurface();
      // Keyboard resize fires surfaceChanged repeatedly;
      // resumePainting on an already-connected surface
      // panics in Servo (Razr crash). Resume only after a
      // real pause; otherwise just resize.
      if(paintingPaused){ paintingPaused=false;
        onGl(()->{servo.resumePainting(sf,s); servo.resize(s);}); }
      else onGl(()->servo.resize(s)); } }
  public void surfaceDestroyed(SurfaceHolder h){ paintingPaused=true; onGl(()->servo.pausePainting()); }
  public void wakeup(){ frameDirty=true; }
  public void onAlert(String m){ runOnUiThread(()->Toast.makeText(this,m,Toast.LENGTH_LONG).show()); }
  public void onLoadStarted(){frameDirty=true;} public void onLoadEnded(){frameDirty=true;}
  public void onTitleChanged(String t){ runOnUiThread(()->setTitle(t)); }
  public void onUrlChanged(String u){ currentUrl=u; frameDirty=true; runOnUiThread(()->url.setText(u)); }
  public void onHistoryChanged(boolean a,boolean b){}
  public void onImeShow(){ runOnUiThread(()->{ imeEditor.requestFocus();
    android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)
      getSystemService(INPUT_METHOD_SERVICE);
    if(imm!=null) imm.showSoftInput(imeEditor,android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT); }); }
  public void onImeHide(){ runOnUiThread(()->{
    android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)
      getSystemService(INPUT_METHOD_SERVICE);
    if(imm!=null) imm.hideSoftInputFromWindow(imeEditor.getWindowToken(),0); }); }
  void confirmDownload(){ String u=currentUrl!=null?currentUrl:url.getText().toString();
    String name=u.substring(u.lastIndexOf('/')+1); if(name.isEmpty()) name="download";
    final String fn=name;
    new android.app.AlertDialog.Builder(this).setTitle("Download file?")
      .setMessage(fn+"\n\n"+u)
      .setPositiveButton("Download",(d,w)->{ try{
        android.app.DownloadManager.Request req=new android.app.DownloadManager.Request(android.net.Uri.parse(u));
        req.setTitle(fn); req.setDescription(u);
        req.setNotificationVisibility(android.app.DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
        req.setDestinationInExternalPublicDir(android.os.Environment.DIRECTORY_DOWNLOADS,fn);
        ((android.app.DownloadManager)getSystemService(DOWNLOAD_SERVICE)).enqueue(req);
        Toast.makeText(this,"Downloading "+fn,Toast.LENGTH_LONG).show();
      }catch(Exception e){ Toast.makeText(this,"Download failed: "+e.getMessage(),Toast.LENGTH_LONG).show(); } })
      .setNegativeButton("Cancel",null).show(); }
  public void onBackPressed(){ onGl(()->servo.goBack()); }
}
