-- QA de E7-S5: la reapertura con key pasa a la versión con respuesta humana
-- (`reopen_issue_with_key(uuid, text, text, text)`, que fija o limpia `human_answer`). La
-- versión de tres argumentos seguía concedida a la app y reabría sin limpiar la respuesta de
-- una reapertura anterior; se elimina para que haya un solo camino.
DROP FUNCTION reopen_issue_with_key(uuid, text, text);
