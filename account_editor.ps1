# Operates only on temporary project snapshots prepared by account_editor.py.
function Read-DirectoryBlock($db,$state){
 $query=$db.CreateCommand()
 $query.CommandText="SELECT lbContext FROM [System] WHERE iID=10 AND strName='ACCESSRIGHT'"
 $bytes=$query.ExecuteScalar()
 $query.Dispose()
 $rows=$state.SecurityUser.rows
 if($bytes -isnot [byte[]] -or $bytes.Length -lt 3286 -or
    [BitConverter]::ToInt32($bytes,3282) -ne $rows.Count){throw 'Unknown account layout'}
 $pos=3286
 $entries=@()
 foreach($row in $rows){
  $start=$pos
  foreach($part in 0,1){
   if($pos+4 -gt $bytes.Length -or [BitConverter]::ToString($bytes,$pos,3) -ne 'FF-FE-FF'){throw 'Record header'}
   $len=[int]$bytes[$pos+3]
   if($len -eq 255 -or $pos+4+2*$len -gt $bytes.Length){throw 'Record size'}
   if($part -eq 1){
    $split=$pos
    if([Text.Encoding]::Unicode.GetString($bytes,$pos+4,2*$len) -cne $row.strName){throw 'Name mismatch'}
   }
   $pos+=4+2*$len
  }
  $entries+=@{id=[int]$row.iID;start=$start;split=$split;end=$pos}
 }
 if($pos -ne $bytes.Length){throw 'Unsupported trailer'}
 return @{raw=$bytes;entries=$entries}
}
function Invoke-AccountEdit($file,$folder){
 $op=Get-Content -LiteralPath "$folder/plan.json" -Raw -Encoding UTF8|ConvertFrom-Json
 $s=Snapshot $file
 if($s.Count -ne 12 -or $s.SecurityGroup.rows.Count -ne 30){throw 'Schema mismatch'}
 $c=Open-McgsReadConnection $file $false
 try{
  $block=Read-DirectoryBlock $c $s
  $q=$c.CreateCommand()
  $id=[int]$op.id
  $row=@($s.SecurityUser.rows|Where-Object {[int]$_.iID -eq $id})
  if($op.action -ne 'group' -and ($row.Count -ne 1 -or $id -le 0 -or $row[0].strName -cne $op.user)){throw 'Unknown user'}
  switch($op.action){
   'group' {
    $g=@($s.SecurityGroup.rows|Where-Object {[int]$_.iID -eq $id})
    if($id -le 0 -or $g.Count -ne 1 -or $g[0].strName -or $g[0].strNote -or $g[0].iTemp1 -ne 0 -or $g[0].iTemp2 -ne 0){throw 'Slot not empty'}
    $g[0].strName=$op.name
    $g[0].strNote=$op.name+[char]9+'fffeff0000000000'
    $q.CommandText="UPDATE SecurityGroup SET strName=?,strNote=? WHERE iID=?"
    $q.Parameters.Add('name',[System.Data.Odbc.OdbcType]::NVarChar,64).Value=$op.name
    $q.Parameters.Add('note',[System.Data.Odbc.OdbcType]::NVarChar,128).Value=$g[0].strNote
   }
   'membership' {
    $row[0].iAccessRight=[string]$op.mask
    $q.CommandText='UPDATE SecurityUser SET iAccessRight=? WHERE iID=?'
    $q.Parameters.Add('mask',[System.Data.Odbc.OdbcType]::Int).Value=[int]$op.mask
   }
   'rename' {
    $row[0].strName=$op.name
    $q.CommandText='UPDATE SecurityUser SET strName=? WHERE iID=?'
    $q.Parameters.Add('name',[System.Data.Odbc.OdbcType]::NVarChar,64).Value=$op.name
   }
   'remove' {
    $s.SecurityUser.rows=@($s.SecurityUser.rows|Where-Object {[int]$_.iID -ne $id})
    $q.CommandText='DELETE FROM SecurityUser WHERE iID=?'
   }
   default {throw 'Unknown action'}
  }
  $q.Parameters.Add('id',[System.Data.Odbc.OdbcType]::Int).Value=$id
  if($q.ExecuteNonQuery() -ne 1){throw 'Unexpected row count'}
  if($op.action -in 'rename','remove'){
   $stream=[IO.MemoryStream]::new()
   $stream.Write($block.raw,0,3282)
   $stream.Write([BitConverter]::GetBytes([int]$s.SecurityUser.rows.Count),0,4)
   foreach($entry in $block.entries){
    if($entry.id -ne $id){
     $stream.Write($block.raw,$entry.start,($entry.end-$entry.start))
    }elseif($op.action -eq 'rename'){
     $stream.Write($block.raw,$entry.start,($entry.split-$entry.start))
     $stream.Write([byte[]](255,254,255,$op.name.Length),0,4)
     $data=[Text.Encoding]::Unicode.GetBytes($op.name)
     $stream.Write($data,0,$data.Length)
    }
   }
   $bytes=$stream.ToArray()
   $stream.Dispose()
   $q.Parameters.Clear()
   $q.CommandText="UPDATE [System] SET lbContext=? WHERE iID=10 AND strName='ACCESSRIGHT'"
   $q.Parameters.Add('data',[System.Data.Odbc.OdbcType]::Image,$bytes.Length).Value=$bytes
   if($q.ExecuteNonQuery() -ne 1){throw 'Settings update failed'}
   $settings=($s.System.rows|Where-Object iID -eq 10).lbContext
   $settings.bytes=$bytes.Length
   $settings.sha256=Get-McgsBlobHash $bytes
  }
 }finally{$c.Close()}
 $actual=Snapshot $file
 foreach($k in $s.Keys){
  if((Get-McgsCanonical $s[$k]) -cne (Get-McgsCanonical $actual[$k])){throw "Mismatch $k"}
 }
 $c=Open-McgsReadConnection $file $true
 try{$null=Read-DirectoryBlock $c $actual}finally{$c.Close()}
 @{verified_tables=$actual.Count}|ConvertTo-Json -Compress
}

function Test-NativeAccountEdit($folder){
 $op=Get-Content "$folder/plan.json" -Raw -Encoding UTF8|ConvertFrom-Json
 $before=Snapshot "$folder/reference.mdb"
 $after=Snapshot "$folder/target.mdb"
 $blocks=foreach($file in 'reference.mdb','target.mdb'){
  $db=Open-McgsReadConnection "$folder/$file" $true
  try{
   $state=if($file -eq 'reference.mdb'){$before}else{$after}
   Read-DirectoryBlock $db $state
  }finally{$db.Close()}
 }
 if((Get-McgsCanonical $before.SecurityGroup) -cne (Get-McgsCanonical $after.SecurityGroup)){throw 'Unexpected group edit'}
 $id=[int]$op.id
 $new=@($after.SecurityUser.rows|Where-Object {[int]$_.iID -eq $id})
 if($new.Count -ne 1 -or $new[0].strName -cne $op.user){throw 'Name mismatch'}
 if($op.action -eq 'create'){
  if($before.SecurityUser.rows.iID -contains [string]$id -or $new[0].iAccessRight -ne 0){throw 'Invalid new user'}
  $after.SecurityUser.rows=@($after.SecurityUser.rows|Where-Object {[int]$_.iID -ne $id})
 }elseif($op.action -ne 'password'){throw 'Bad plan'}
 if((Get-McgsCanonical $before.SecurityUser) -cne (Get-McgsCanonical $after.SecurityUser)){throw 'Unexpected user edit'}
 $a,$b=$blocks
 for($i=0;$i -lt 3282;$i++){if($a.raw[$i] -ne $b.raw[$i]){throw 'Incompatible settings'}}
 foreach($entry in $a.entries){
  $other=@($b.entries|Where-Object {$_.id -eq $entry.id})
  if($other.Count -ne 1){throw 'Unexpected login change'}
  $r=$other[0]
  $same=($entry.end-$entry.start -eq $r.end-$r.start)
  if($same){
   for($i=0;$i -lt ($entry.end-$entry.start);$i++){
    if($a.raw[$i+$entry.start] -ne $b.raw[$i+$r.start]){$same=$false;break}
   }
  }
  if($same -eq ($op.action -eq 'password' -and $entry.id -eq $id)){throw 'Unexpected settings edit'}
 }
 @{verified=$true}|ConvertTo-Json -Compress
}

function Invoke-LocalAccountEdit($file,$op){
 $state=Snapshot $file
 $users=$state.SecurityUser
 $id=[int]$op.id
 if($state.Count -ne 12 -or $state.SecurityGroup.rows.Count -ne 30 -or $id -le 0 -or
    ($users.columns -join ',') -cne 'iID,strName,strPassword,strNote,iTemp1,iTemp2,iAccessRight'){
  throw 'Unsupported schema'
 }
 $create=$op.action -eq 'local_create'
 $c=Open-McgsReadConnection $file $true
 try{$block=Read-DirectoryBlock $c $state}finally{$c.Close()}
 if($create){
  if($id -ne (1+[int]$users.rows[-1].iID) -or $users.rows.strName -contains $op.user){throw 'Invalid new account'}
 }else{
  $row=@($users.rows|Where-Object {[int]$_.iID -eq $id -and $_.strName -ceq $op.user})
  if($row.Count -ne 1 -or $null -ne $row[0].strPassword){throw 'Unknown account layout'}
 }
 if(!$op.commit){return @{layout_checked=$true}}
 $inputData=Request-AccountSecret $op
 if($null -eq $inputData){return @{cancelled=$true}}
 if($inputData.replacement -cnotmatch '\A[A-Za-z0-9]{8,16}\z'){throw 'Unsupported input'}
 if(!$create){
  $entry=$block.entries|Where-Object {$_.id -eq $id}
  $current=[Text.Encoding]::Unicode.GetBytes([string]$inputData.current)
  $matchesCurrent=($current.Length -eq ($entry.split-$entry.start-4))
  if($matchesCurrent){
   for($i=0;$i -lt $current.Length;$i++){
    if($current[$i] -ne $block.raw[$entry.start+4+$i]){$matchesCurrent=$false}
   }
  }
  [Array]::Clear($current,0,$current.Length)
  if(!$matchesCurrent -or $inputData.current -ceq $inputData.replacement){return @{declined=$true}}
 }
 $stream=[IO.MemoryStream]::new()
 try{
  if($create){
   $stream.Write($block.raw,0,3282)
   $stream.Write([BitConverter]::GetBytes([int]($users.rows.Count+1)),0,4)
   $stream.Write($block.raw,3286,($block.raw.Length-3286))
  }else{$stream.Write($block.raw,0,$entry.start)}
  $fields=@($inputData.replacement)
  if($create){$fields+=$op.user}
  foreach($field in $fields){
   $encoded=[Text.Encoding]::Unicode.GetBytes($field)
   $stream.Write([byte[]](255,254,255,$field.Length),0,4)
   $stream.Write($encoded,0,$encoded.Length)
   [Array]::Clear($encoded,0,$encoded.Length)
  }
  if(!$create){$stream.Write($block.raw,$entry.split,($block.raw.Length-$entry.split))}
  $bytes=$stream.ToArray()
 }finally{$stream.Dispose();$inputData.Clear()}
 $c=Open-McgsReadConnection $file $false
 try{
  $q=$c.CreateCommand()
  if($create){
   $q.CommandText='INSERT INTO SecurityUser (iID,strName,strNote,iTemp1,iTemp2,iAccessRight) VALUES (?,?,?,0,0,0)'
   $q.Parameters.Add('id',[System.Data.Odbc.OdbcType]::Int).Value=$id
   foreach($p in 'login','note'){
    $q.Parameters.Add($p,[System.Data.Odbc.OdbcType]::NVarChar,64).Value=$op.user
   }
   if($q.ExecuteNonQuery() -ne 1){throw 'Insert failed'}
   $users.rows+=@([pscustomobject][ordered]@{iID=[string]$id;strName=$op.user;strPassword=$null;strNote=$op.user;iTemp1='0';iTemp2='0';iAccessRight='0'})
   $q.Parameters.Clear()
  }
  $q.CommandText="UPDATE [System] SET lbContext=? WHERE iID=10 AND strName='ACCESSRIGHT'"
  $q.Parameters.Add('data',[System.Data.Odbc.OdbcType]::Image,$bytes.Length).Value=$bytes
  if($q.ExecuteNonQuery() -ne 1){throw 'Update failed'}
  $settings=($state.System.rows|Where-Object iID -eq 10).lbContext
  $settings.bytes=$bytes.Length
  $settings.sha256=Get-McgsBlobHash $bytes
 }finally{$c.Close()}
 $actual=Snapshot $file
 foreach($k in $state.Keys){
  if((Get-McgsCanonical $state[$k]) -cne (Get-McgsCanonical $actual[$k])){throw "Mismatch $k"}
 }
 $c=Open-McgsReadConnection $file $true
 try{$null=Read-DirectoryBlock $c $actual}finally{$c.Close()}
 return @{verified_tables=$actual.Count;layout_checked=$true}
}
