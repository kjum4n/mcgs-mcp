param([string]$Folder,[switch]$Apply,[switch]$CompareSettings,[switch]$Isolate,[switch]$Edit)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$ErrorActionPreference='Stop'
function Get-McgsBlobHash([byte[]]$Value) {
 $hash=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($hash.ComputeHash($Value))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
}
function Open-McgsReadConnection([string]$Path,[bool]$ReadOnly) {
 $mcgsConnection=New-Object System.Data.Odbc.OdbcConnection
 $mcgsConnection.ConnectionString='Driver={Microsoft Access Driver (*.mdb, *.accdb)};Dbq='+$Path+';ReadOnly='+[int]$ReadOnly+';'
 $mcgsConnection.Open();return $mcgsConnection
}
function Get-McgsSnapshot($Connection) {
 $snapshot=[ordered]@{}
 foreach($table in @($Connection.GetSchema('Tables') | Where-Object TABLE_TYPE -eq 'TABLE' | Sort-Object TABLE_NAME)) {
  $name=$table.TABLE_NAME;$cmd=$Connection.CreateCommand();$cmd.CommandText='SELECT * FROM ['+$name.Replace(']',']]')+'] ORDER BY 1';$reader=$cmd.ExecuteReader();$rows=@();$columns=@()
  try {
   for($i=0;$i -lt $reader.FieldCount;$i++){$columns+=@($reader.GetName($i))}
   while($reader.Read()) {
    $row=[ordered]@{}
    for($i=0;$i -lt $reader.FieldCount;$i++){
     $value=$reader.GetValue($i)
     if($value -is [byte[]]){$cell=[ordered]@{bytes=$value.Length;sha256=(Get-McgsBlobHash $value)}}elseif($value -is [DBNull]){$cell=$null}else{$cell=[string]$value}
     $row[$reader.GetName($i)]=$cell
    }
    $rows+=@([PSCustomObject]$row)
   }
  }finally{$reader.Close();$cmd.Dispose()}
  $snapshot[$name]=[PSCustomObject]@{columns=$columns;rows=$rows}
 }
 return $snapshot
}
function Get-McgsCanonical($Value){return ConvertTo-Json -InputObject $Value -Depth 15 -Compress}
function Snapshot($path){
 $c=Open-McgsReadConnection $path $true
 try{return Get-McgsSnapshot $c}finally{$c.Close()}
}
function Export-Accounts($path){
 $c=Open-McgsReadConnection $path $true
 try{
  $result=@{}
  foreach($table in 'SecurityUser','SecurityGroup','WndUser','Stgy'){
   $q=$c.CreateCommand()
   $q.CommandText=switch($table){
    'SecurityUser' {'SELECT iID,strName,iAccessRight FROM SecurityUser ORDER BY iID'}
    'SecurityGroup' {'SELECT iID,strName FROM SecurityGroup ORDER BY iID'}
    'WndUser' {'SELECT iID,lbObjects FROM WndUser'}
    'Stgy' {'SELECT iStgyID,lbObjects FROM Stgy'}
   }
   $r=$q.ExecuteReader()
   $rows=@()
   while($r.Read()){
    $id=[int]$r[0]
    if($table -like 'Security*'){
     $item=@{id=$id;name=[string]$r[1]}
     if($table -eq 'SecurityUser'){$item.rights=[int]$r[2]}
     $rows+=,$item
    }elseif($r[1] -is [byte[]]){
     [IO.File]::WriteAllBytes("$Folder/$table.$id.bin",$r[1])
    }
   }
   $result[$table]=$rows
   $r.Close();$q.Dispose()
  }
  $result|ConvertTo-Json -Compress -Depth 5
 }finally{$c.Close()}
}
$t="$Folder/target.mdb"
if($Edit){
 . "$PSScriptRoot/account_editor.ps1"
 $request=Get-Content "$Folder/plan.json" -Raw -Encoding UTF8|ConvertFrom-Json
 if($request.action -in 'create','password'){Test-NativeAccountEdit $Folder}
 elseif($request.action -in 'local_create','local_password'){
  . "$PSScriptRoot/account_dialog.ps1"
  Invoke-LocalAccountEdit $t $request|ConvertTo-Json -Compress
 }
 else{Invoke-AccountEdit $t $Folder}
 exit 0
}
if($Isolate){
 # The output starts as the native Designer save. Never reconstruct credentials.
 $base="$Folder/reference.mdb"
 $expected=Snapshot $base
 $saved=Snapshot $t
 if($expected.Count -ne 12 -or $saved.Count -ne 12){throw 'Unsupported project layout'}
 foreach($table in 'SecurityUser','SecurityGroup'){
  if((Get-McgsCanonical $expected[$table].columns) -cne (Get-McgsCanonical $saved[$table].columns)){throw 'Schema mismatch'}
  $expected[$table]=$saved[$table]
 }
 $access=@($saved.System.rows|Where-Object { $_.iID -eq 10 -and $_.strName -ceq 'ACCESSRIGHT' })
 $old=@($expected.System.rows|Where-Object { $_.iID -eq 10 -and $_.strName -ceq 'ACCESSRIGHT' })
 if($access.Count -ne 1 -or $old.Count -ne 1){throw 'Missing settings'}
 $old[0].lbContext=$access[0].lbContext
 $changes=@()
 foreach($table in 'System','Stgy','Trigger'){
  $col=if($table -eq 'Stgy'){'lbObjects'}else{'lbContext'}
  $key=if($table -eq 'Stgy'){'iStgyID'}else{'iID'}
  $ids=switch($table){'System'{6};'Stgy'{0};'Trigger'{2,38,60,62,63,64,83}}
  foreach($id in $ids){
   $left=@($expected[$table].rows|Where-Object {$_.$key -eq $id})
   $right=@($saved[$table].rows|Where-Object {$_.$key -eq $id})
   if(!$left.Count -and !$right.Count){continue}
   if($left.Count -ne 1 -or $right.Count -ne 1){throw 'Ambiguous ID'}
   if($left[0].$col.sha256 -eq $right[0].$col.sha256){continue}
   $changes+=@{table=$table;key=$key;id=$id;column=$col}
   $right[0].$col=$left[0].$col
  }
 }
 foreach($k in $expected.Keys){
  if((Get-McgsCanonical $saved[$k]) -cne (Get-McgsCanonical $expected[$k])){throw 'Unrelated edits'}
 }
 $reader=Open-McgsReadConnection $base $true
 try{
  $writer=Open-McgsReadConnection $t $false
  try{
   foreach($op in $changes){
    $table=$op.table;$col=$op.column;$id=$op.id;$key=$op.key
    $read=$reader.CreateCommand()
    $read.CommandText="SELECT [$col] FROM [$table] WHERE [$key]=$id"
    $value=$read.ExecuteScalar()
    $read.Dispose()
    $q=$writer.CreateCommand()
    $q.CommandText="UPDATE [$table] SET [$col]=? WHERE [$key]=$id"
    $q.Parameters.Add('blob',[System.Data.Odbc.OdbcType]::Image,$value.Length).Value=$value
    if($q.ExecuteNonQuery() -ne 1){throw 'Unexpected row count'}
    $q.Dispose()
   }
  }finally{$writer.Close()}
 }finally{$reader.Close()}
 $actual=Snapshot $t
 foreach($k in $expected.Keys){
  if((Get-McgsCanonical $actual[$k]) -cne (Get-McgsCanonical $expected[$k])){throw 'Readback mismatch'}
 }
 @{verified_tables=$actual.Count;restored=$changes}|ConvertTo-Json -Depth 5 -Compress
 exit 0
}
if($CompareSettings){
 $values=foreach($file in $t,"$Folder/reference.mdb"){
  $c=Open-McgsReadConnection $file $true
  try{
   $q=$c.CreateCommand()
   $q.CommandText="SELECT lbContext FROM [System] WHERE iID=10 AND strName='ACCESSRIGHT'"
   $v=$q.ExecuteScalar()
   if($v -isnot [byte[]]){throw 'Unsupported settings'}
   Get-McgsBlobHash $v
  }finally{$c.Close()}
 }
 @{settings_changed=($values[0] -cne $values[1])}|ConvertTo-Json -Compress
 exit 0
}
if(!$Apply){Export-Accounts $t;exit 0}
# Only prevalidated, paired local profiles. No SQL supplied by the client.
$ref="$Folder/reference.mdb"
$s=Snapshot $t
$a=Snapshot $ref
if((Get-McgsCanonical $s.SecurityGroup) -cne (Get-McgsCanonical $a.SecurityGroup)){throw 'different groups'}
if($s.SecurityUser.rows.Count -ne 1 -or $s.SecurityUser.rows[0].strName -cne 'Person_in_charge' -or $a.SecurityUser.rows.Count -ne 2){throw 'unsupported user set'}
$c=Open-McgsReadConnection $t $false
$reader=Open-McgsReadConnection $ref $true
try{
 $q=$c.CreateCommand()
 $admin,$engineer=$a.SecurityUser.rows
 if($admin.iID -ne 0 -or $admin.strName -cne 'Administrator' -or
    $engineer.strName -cne 'Engineer' -or $engineer.iID -le 0 -or
    $admin.iAccessRight -ne 1 -or $engineer.iAccessRight -ne 1){throw 'role mismatch'}
 $q.CommandText="UPDATE SecurityUser SET strName=? WHERE iID=0 AND strName='Person_in_charge'"
 $q.Parameters.Add('admin',[System.Data.Odbc.OdbcType]::NVarChar,64).Value=$admin.strName
 if($q.ExecuteNonQuery() -ne 1){throw 'rename failed'}
 $q.Parameters.Clear()
 $q.CommandText="INSERT INTO SecurityUser (iID,strName,strNote,iTemp1,iTemp2,iAccessRight) VALUES (?,?,?,?,?,?)"
 foreach($field in 'iID','strName','strNote','iTemp1','iTemp2','iAccessRight'){
  if($field -like 'str*'){
   $q.Parameters.Add($field,[System.Data.Odbc.OdbcType]::NVarChar,255).Value=$engineer.$field
  }else{
   $q.Parameters.Add($field,[System.Data.Odbc.OdbcType]::Int).Value=[int]$engineer.$field
  }
 }
 if($q.ExecuteNonQuery() -ne 1){throw 'copy failed'}
 $s['SecurityUser']=$a.SecurityUser
 $changed=@()
 foreach($table in 'Stgy','System','WndUser'){
  $key=$s[$table].columns[0]
  $col=if($table -eq 'System'){'lbContext'}else{'lbObjects'}
  foreach($row in $s[$table].rows){
   $id=[int]$row.$key
   $other=@($a[$table].rows|Where-Object {$_.$key -eq $id})
   if($other.Count -ne 1){throw 'ambiguous reference'}
   $expected=$other[0].$col
   if($row.$col.sha256 -eq $expected.sha256){continue}
   if(($table -eq 'System' -and $id -notin 6,10) -or ($table -eq 'WndUser' -and $id -notin 3,24,71,81,85) -or ($table -eq 'Stgy' -and $id -ne 0)){throw 'unexpected change'}
   $read=$reader.CreateCommand()
   $read.CommandText="SELECT [$col] FROM [$table] WHERE [$key]=$id"
   $value=$read.ExecuteScalar()
   $read.Dispose()
   $q.Parameters.Clear()
   $q.CommandText="UPDATE [$table] SET [$col]=? WHERE [$key]=$id"
   $q.Parameters.Add('blob',[System.Data.Odbc.OdbcType]::Image,$value.Length).Value=$value
   if($q.ExecuteNonQuery() -ne 1){throw 'object write failed'}
   $row.$col=$expected
   $changed+="$table.$id"
  }
 }
}finally{$reader.Close();$c.Close()}
$v=Snapshot $t
foreach($k in $s.Keys){
 $got=Get-McgsCanonical $v[$k]
 if($got -cne (Get-McgsCanonical $s[$k]) -or $got -cne (Get-McgsCanonical $a[$k])){throw "verification failed $k"}
}
if($v.Count -ne 12 -or $a.Count -ne 12){throw 'unexpected tables'}
@{verified_tables=$v.Count;changed_objects=$changed}|ConvertTo-Json -Compress
