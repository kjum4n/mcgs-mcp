# Local-only dialog. No passwords in command arguments, JSON, logs or the clipboard.
function Request-AccountSecret($op) {
 Add-Type -AssemblyName System.Windows.Forms
 Add-Type -AssemblyName System.Drawing
 $form=New-Object Windows.Forms.Form
 $form.Text='MCGS • локальная копия для Simulation'
 $form.StartPosition='CenterScreen'
 $form.FormBorderStyle='FixedDialog'
 $form.MaximizeBox=$false
 $form.MinimizeBox=$false
 $form.Font=New-Object Drawing.Font('Segoe UI',10)
 $form.ClientSize=New-Object Drawing.Size(540,360)
 $form.TopMost=$true
 function Add-Control($type,$text,$x,$y,$w,$h){
  $control=New-Object "Windows.Forms.$type"
  $control.Text=$text
  $control.SetBounds($x,$y,$w,$h)
  $form.Controls.Add($control)
  return $control
 }
 $title=if($op.action -eq 'local_create'){'Новый пользователь без групп'}else{'Смена пароля'}
 $null=Add-Control Label "$title   •   $($op.user)" 18 15 505 25
 $null=Add-Control Label "$($op.project)   •   SHA256 $($op.source.Substring(0,12))" 18 43 505 28
 $fields=@{}
 $y=82
 foreach($pair in @(@('old','Текущий пароль'),@('new','Новый пароль'),@('confirm','Повторите пароль'))){
  if($pair[0] -eq 'old' -and $op.action -eq 'local_create'){continue}
  $null=Add-Control Label $pair[1] 18 $y 185 27
  $box=Add-Control TextBox '' 207 $y 308 28
  $box.UseSystemPasswordChar=$true
  $box.MaxLength=254
  $fields[$pair[0]]=$box
  $y+=40
 }
 $message=Add-Control Label 'Для тестовой копии используйте отдельный пароль из 8–16 латинских букв или цифр.' 18 212 500 56
 $ok=Add-Control Button 'Создать копию' 205 288 160 38
 $cancel=Add-Control Button 'Отмена' 379 288 136 38
 $cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
 $form.AcceptButton=$ok
 $form.CancelButton=$cancel
 $ok.Add_Click({
  $message.ForeColor=[Drawing.Color]::DarkRed
  if($fields.new.Text -cnotmatch '\A[A-Za-z0-9]{8,16}\z'){
   $message.Text='Введите 8–16 латинских букв или цифр.'
  }elseif($fields.new.Text -cne $fields.confirm.Text){
   $message.Text='Пароли не совпадают.'
  }elseif($fields.old -and $fields.old.Text -ceq $fields.new.Text){
   $message.Text='Новый пароль совпадает с текущим.'
  }else{$form.DialogResult=[Windows.Forms.DialogResult]::OK}
 })
 $timer=New-Object Windows.Forms.Timer
 $timer.Interval=85000
 $timer.Add_Tick({$form.Close()})
 try{
  $timer.Start()
  if($form.ShowDialog() -ne [Windows.Forms.DialogResult]::OK){return $null}
  return @{current=if($fields.old){$fields.old.Text}else{''};replacement=$fields.new.Text}
 }finally{
  $timer.Dispose()
  foreach($box in $fields.Values){$box.Clear()}
  $form.Dispose()
 }
}
